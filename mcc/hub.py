"""The hub: owns the device connections, pollers, collectors, live state and history, and fans
events out to every open console over server-sent events."""

from __future__ import annotations

import copy
import ipaddress
import queue
import socket
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Set, Tuple

from .actions import BLOCK_LIST, QUARANTINE_LIST, ActionEngine
from .advisor import REFRESH_S, Advisor
from .collectors import FlowParser, UdpCollector, classify, level_of, split_syslog
from .config import Config
from .classify import CATEGORIES
from .detect import RULES, Detector
from .geo import Geo
from .identify import KINDS, Fingerprints, apply_override, identify
from .overrides import Overrides
from .names import NameMemory
from .oui import MacVendors, normalise_mac
from .pins import Pins
from . import plex as plexmod
from .plex import Plex, PlexError
from .plexevents import PlexEvents
from . import qbt as qbtmod
from .qbt import Qbt, QbtError
from .routeros import CertificateChanged, RouterOS, RouterOSError, local_ip_toward
from .setup_plan import SetupPlanner
from .rosswitch import RouterOSSwitch, detect_os
from .swos import SwOS, SwOSError
from .traffic import TrafficModel, lan_flow_ends
from . import topology
from . import cabling
from . import vlanconf
from . import vlans
from .util import in_networks, is_local_scope, ip_obj, parse_duration, parse_networks, to_bool, to_float, to_int

HIST = 900  # points kept per series (30 min at the default 2 s poll)
# Optional tables read to identify devices: a router without the package (or menu) answers with an error, and
# MCC then leaves that table alone for a while instead of asking every poll.
WIFI_TABLES = ("/interface/wifi/registration-table", "/interface/wireless/registration-table",
               "/caps-man/registration-table", "/interface/wifiwave2/registration-table")
RETRY_TABLE_S = 600


# RouterOS interface types that are VPN tunnels (pppoe-out is an Internet uplink, not a VPN)
VPN_TYPES = {"wg": "WireGuard", "wireguard": "WireGuard", "ovpn-out": "OpenVPN", "ovpn-client": "OpenVPN",
             "l2tp-out": "L2TP", "sstp-out": "SSTP", "pptp-out": "PPTP", "gre-tunnel": "GRE", "ipip-tunnel": "IPIP",
             "eoip-tunnel": "EoIP", "6to4-tunnel": "6to4", "vxlan": "VXLAN", "zerotier": "ZeroTier"}

class SwitchLink:
    """A switch MCC reads (never writes): its reader, state, ports, port history and learnt MAC table. Each is
    polled by its own thread, so a slow or unreachable switch never holds up the others."""
    TOPO_EVERY = 30.0
    VLAN_EVERY = 60.0

    def __init__(self, sid: str) -> None:
        self.id = sid
        self.client: Any = None
        self.status: Dict[str, Any] = {"state": "off", "error": "", "last_ok": 0.0, "kind": ""}
        self.ports: List[Dict[str, Any]] = []
        self.sys: Dict[str, Any] = {}
        self.prev: Dict[int, Tuple[float, float, float]] = {}
        self.hist: Dict[int, Deque[Tuple[float, float, float]]] = defaultdict(lambda: deque(maxlen=HIST))
        self.topo: Dict[str, Any] = {"hosts": [], "neighbors": [], "table": None}
        self.topo_at = 0.0
        self.vlan: Dict[str, Any] = {}  # RouterOS switches only: the VLAN configuration (mcc/vlanconf.py)
        self.vlan_at = 0.0
        self.vlan_error = ""
        self.stop = threading.Event()


class QbtLink:
    """qBittorrent: its client, connection state and the torrents list, refreshed by its own poll
    thread so a slow or unreachable qBittorrent never holds up the router or switches. wake lets a
    pause/resume get the list refreshed right away instead of waiting out the poll interval."""

    def __init__(self) -> None:
        self.client: Optional[Qbt] = None
        self.status: Dict[str, Any] = {"state": "off", "error": "", "last_ok": 0.0}
        self.torrents: List[Dict[str, Any]] = []
        self.total = 0  # torrents may outnumber what's kept in self.torrents (qbt.LIST_CAP)
        self.stop = threading.Event()
        self.wake = threading.Event()


class PlexLink:
    """Plex Media Server: its client, connection state and the active streams, refreshed by its own
    poll thread so a slow or unreachable Plex never holds up the router or switches."""

    def __init__(self) -> None:
        self.client: Optional[Plex] = None
        self.status: Dict[str, Any] = {"state": "off", "error": "", "last_ok": 0.0, "version": ""}
        self.sessions: List[Dict[str, Any]] = []
        self.fails = 0  # consecutive /identity failures: a few before the state flips to error
        self.stop = threading.Event()
        self.wake = threading.Event()


class Broadcaster:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.clients: Set["queue.Queue[Tuple[str, Any]]"] = set()
        self.ticks_skipped = 0
        self.resyncs = 0

    def subscribe(self) -> "queue.Queue[Tuple[str, Any]]":
        q: "queue.Queue[Tuple[str, Any]]" = queue.Queue(maxsize=400)
        with self.lock:
            self.clients.add(q)
        return q

    def unsubscribe(self, q: "queue.Queue[Tuple[str, Any]]") -> None:
        with self.lock:
            self.clients.discard(q)

    # a client this far behind gets no new ticks until it catches up: each tick is a full snapshot that
    # supersedes the last, so dropping stale ones loses nothing -- forcing a resync would rebuild its page
    TICK_BACKLOG = 8

    def publish(self, event: str, data: Any) -> None:
        with self.lock:
            dead = []
            for q in self.clients:
                if event == "tick" and q.qsize() >= self.TICK_BACKLOG:
                    self.ticks_skipped += 1
                    continue
                try:
                    q.put_nowait((event, data))
                except queue.Full:
                    dead.append(q)  # a stalled browser tab; it reconnects and resyncs
            self.resyncs += len(dead)
            for q in dead:
                self.clients.discard(q)
                try:
                    q.put_nowait(("resync", {}))
                except queue.Full:
                    pass


class Hub:
    def __init__(self, cfg: Config, data_dir: Optional[Path] = None):
        self.cfg = cfg
        self.data_dir = Path(data_dir or cfg.data_dir)
        self.bus = Broadcaster()
        self.lock = threading.RLock()
        self.ros: Optional[RouterOS] = None
        self._ros_slow: Optional[RouterOS] = None
        self.switches: Dict[str, SwitchLink] = {s["id"]: SwitchLink(s["id"]) for s in cfg.get("switches") or []}
        self.qbtlink = QbtLink()
        self.plexlink = PlexLink()
        self._plexnet: Dict[str, Any] = {}  # router-side Plex connectivity: NAT rule, DDNS, back-to-home
        self.plex_events = PlexEvents(self.data_dir)
        self.router_host_ip = ""
        self.router_status: Dict[str, Any] = {"state": "disconnected", "error": "", "last_ok": 0.0, "tasks": {}}
        self.router_info: Dict[str, Any] = {}
        self.ifaces: Dict[str, Dict[str, Any]] = {}
        self._if_prev: Dict[str, Tuple[float, int, int]] = {}
        self.iface_hist: Dict[str, Deque[Tuple[float, float, float]]] = defaultdict(lambda: deque(maxlen=HIST))
        self.health_hist: Deque[Tuple[float, float, float]] = deque(maxlen=HIST)
        self.lan_hist: Deque[Tuple[float, float, float]] = deque(maxlen=HIST)  # (t, to clients, to servers)
        # the bridge: does bridged traffic go through the IP firewall (use-ip-firewall), and which ports the switch
        # chip forwards in hardware -- together they decide what device-to-device traffic the router can see
        self.bridge_fw: Optional[bool] = None
        self.bridge_ports: Dict[str, Dict[str, Any]] = {}
        self.neighbors: List[Dict[str, Any]] = []  # the router's /ip/neighbor (LLDP / CDP / MNDP)
        self.last_hosts: List[Dict[str, Any]] = []  # LAN hosts' Internet rates, from the last tick
        self.devices: Dict[str, Dict[str, Any]] = {}
        self.mac_of: Dict[str, str] = {}  # LAN address -> MAC
        self.vendors = MacVendors(self.data_dir)  # IEEE MAC vendor registry (bundled snapshot, or refreshed in Setup)
        self.fingerprints = Fingerprints(self.data_dir)  # what each device's traffic revealed about it
        self.overrides = Overrides(self.data_dir)  # what you said a device is, over MCC's guess
        self.ident_auto: Dict[str, Dict[str, Any]] = {}  # MAC -> MCC's own guess, before any override
        self._table_off: Dict[str, float] = {}  # optional router tables that errored -> retry after
        self.ip_names: Dict[str, str] = {}
        self.dns_names: Dict[str, str] = {}
        self.dns_chains: Dict[str, List[str]] = {}
        self.name_memory = NameMemory(self.data_dir)  # names seen before: kept across restarts and DNS-cache expiry
        self.router_addrs: Set[str] = set()
        self.router_nets: List[Tuple[str, Any]] = []  # (interface, network)
        self.vlan_conf: Dict[str, Any] = {}  # the router's VLAN configuration (mcc/vlanconf.py); {} until read
        self.addr_iface: Dict[str, str] = {}  # router address -> its interface
        self.vpn_peers: List[Dict[str, Any]] = []  # WireGuard peers
        self.gateways: Set[str] = set()
        self._wan: Set[str] = set()
        self.entries: List[Dict[str, Any]] = []
        self.blocked: Set[str] = set()
        self.logs: Deque[Dict[str, Any]] = deque(maxlen=3000)
        self.log_seq = 0
        self._log_pending: List[Dict[str, Any]] = []
        self._last_log_id = -1
        self.syslog_at = 0.0
        self.flow_records = 0
        self._flow_rate: Deque[Tuple[float, int]] = deque(maxlen=120)
        self._mcc_ip = ""
        self._force: Set[str] = set()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self.threads: List[threading.Thread] = []
        self.started = time.time()

        self.traffic = TrafficModel(self.lan_nets, lambda: self.router_addrs, self.name_of, self.names_of)
        self.traffic.path_of = self._path_of
        self.traffic.segment_of = self._segment_of
        # Threat updates are coalesced and sent with the tick: during a scan or a busy torrent swarm a
        # threat can be updated hundreds of times a second, and each update carries its evidence.
        self._threat_dirty: Dict[str, Dict[str, Any]] = {}
        self._dirty_lock = threading.Lock()
        self.tick_ms = 0.0
        self.detector = Detector(cfg, self.is_lan, self.data_dir, on_change=self._threat_changed)
        self.detector.on_suppressions = lambda lst: self.publish("ignore", lst)
        self.actions = ActionEngine(self, self.data_dir)
        self.setup = SetupPlanner(self, self.data_dir)
        self.advisor = Advisor(self, self.data_dir)
        self.geo = Geo(cfg, self.data_dir)
        self.pins = Pins(self.data_dir)
        self.flow_parser = FlowParser()
        col = cfg.get("collectors")
        self.flow_col = UdpCollector("flows", col["bind"], int(col["flow_port"]), self._on_flow, self._allowed)
        self.syslog_col = UdpCollector("syslog", col["bind"], int(col["syslog_port"]), self._on_syslog, self._allowed)

    # ------------------------------------------------------------------------------------------
    # lifecycle
    # ------------------------------------------------------------------------------------------
    def start(self, fallback_ports: bool = False) -> None:
        for c in (self.flow_col, self.syslog_col):
            try:
                c.open()
            except OSError as e:
                if fallback_ports:
                    c.port = 0
                    c.open()
                else:
                    c.last_error = "cannot listen on UDP {}: {}".format(c.port, e)
            c.start()
        for name, fn in (("fast", self._fast_loop), ("slow", self._slow_loop), ("tick", self._tick_loop)):
            t = threading.Thread(target=fn, name="mcc-" + name, daemon=True)
            t.start()
            self.threads.append(t)
        # Plex reachability and connectivity checks start on their own -- unlike qBittorrent's
        # password, Plex's /identity needs no token, so there's no credential to lose on restart
        pcfg = self.cfg.get("plex") or {}
        if (pcfg.get("host") or "").strip():
            self._start_plex(Plex(pcfg["host"], "", pcfg.get("scheme") or "http", int(pcfg.get("port") or 0) or None))

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        self.flow_col.stop()
        self.syslog_col.stop()
        self.name_memory.save()
        self.fingerprints.save()
        for r in (self.ros, self._ros_slow):
            if r:
                r.close()
        for link in list(self.switches.values()):
            self._stop_switch(link)
        self._stop_qbt(self.qbtlink)
        self._stop_plex(self.plexlink)

    def publish(self, event: str, data: Any) -> None:
        self.bus.publish(event, data)

    def refresh_soon(self, *what: str) -> None:
        self._force.update(what or ("meta", "conns"))
        self._wake.set()

    # ------------------------------------------------------------------------------------------
    # connections
    # ------------------------------------------------------------------------------------------
    def connect_router(self, host: str, user: str, password: str, scheme: str = "https", port: int = 0,
                       verify_tls: bool = False, pin: bool = True, repin: bool = False) -> Dict[str, Any]:
        host = host.strip()
        if not host or not user:
            raise RouterOSError("router address and user are required")
        pinned = "" if repin else (self.cfg.get("router.pinned_sha256") or "")
        if self.cfg.get("router.host") != host:
            pinned = ""  # a different router: don't hold it to the old one's certificate
        ros = RouterOS(host, user, password, scheme, port or None, verify_tls, pinned)
        self.router_status.update({"state": "connecting", "error": ""})
        try:
            res = ros.get("/system/resource") or {}
            ident = ros.get("/system/identity") or {}
        except RouterOSError as e:
            self.router_status.update({"state": "error", "error": str(e)})
            raise
        newly_pinned = ""
        if scheme == "https" and pin and not pinned and ros.fingerprint:
            ros.pinned = ros.fingerprint
            newly_pinned = ros.fingerprint
        self.cfg.update({"router": {"host": host, "user": user, "scheme": scheme, "port": port,
                                    "verify_tls": verify_tls,
                                    "pinned_sha256": ros.pinned if scheme == "https" and pin else ""}})
        try:
            self.router_host_ip = socket.gethostbyname(host)
        except OSError:
            self.router_host_ip = host
        self._mcc_ip = ""
        self._table_off.clear()
        old = (self.ros, self._ros_slow)
        with self.lock:
            self.ros, self._ros_slow = ros, ros.clone()
            self.router_status.update({"state": "ok", "error": "", "last_ok": time.time()})
            self.router_info.update({"identity": (ident or {}).get("name", ""), "board": res.get("board-name", ""),
                                     "version": res.get("version", "")})
        for r in old:
            if r:
                r.close()
        self.refresh_soon("meta", "conns", "devices", "log", "dns", "health")
        self.publish("status", self.status())
        return {"identity": self.router_info.get("identity"), "board": res.get("board-name"),
                "version": res.get("version"), "fingerprint": ros.fingerprint, "newly_pinned": newly_pinned,
                "pinned": ros.pinned}

    def disconnect_router(self) -> None:
        with self.lock:
            old = (self.ros, self._ros_slow)
            self.ros = self._ros_slow = None
            self.router_status.update({"state": "disconnected", "error": ""})
        for r in old:
            if r:
                r.close()
        self.publish("status", self.status())

    # -- switches: as many as you have ------------------------------------------------------------
    def switch_cfg(self, sid: str) -> Dict[str, Any]:
        return next((s for s in self.cfg.get("switches") or [] if s["id"] == sid), {})

    def switch_label(self, sid: str) -> str:
        c, link = self.switch_cfg(sid), self.switches.get(sid)
        return c.get("name") or (link.sys.get("identity") if link else "") or c.get("host") or sid

    def _save_switch(self, sid: str, **fields: Any) -> None:
        from .config import SWITCH_DEFAULTS
        lst = self.cfg.get("switches") or []
        hit = next((s for s in lst if s["id"] == sid), None)
        if hit is None:
            hit = dict(SWITCH_DEFAULTS, id=sid)
            lst.append(hit)
        hit.update(fields)
        self.cfg.update({"switches": lst})

    def connect_switch(self, host: str, user: str, password: str, scheme: str = "http",
                       kind: str = "auto", sid: str = "", name: Optional[str] = None) -> Dict[str, Any]:
        """kind: 'auto' (detect), 'swos' or 'routeros'. CRS switches can run either OS. sid: which of your
        switches (blank: the one at this address, or a new one)."""
        host = host.strip()
        if kind not in ("auto", "swos", "routeros"):
            raise SwOSError("switch type must be auto, swos or routeros")
        detected = detect_os(host, scheme) if kind == "auto" else kind
        if detected == "unknown":
            raise SwOSError("couldn't reach {} over {}, or it isn't a MikroTik switch (no RouterOS REST API "
                            "and no SwOS web UI answered)".format(host, scheme.upper()))
        if detected == "routeros":
            sw: Any = RouterOSSwitch(host, user or "admin", password or "", scheme)
            try:
                data = sw.read()
            except RouterOSError as e:
                sw.close()
                raise SwOSError("the switch runs RouterOS; its REST API said: {}{}".format(
                    e, " (the www or www-ssl service must be enabled, and the user needs the rest-api policy)"
                    if e.status in (0, 403) else ""))
        else:
            sid = sid or next((c["id"] for c in self.cfg.get("switches") or [] if c.get("host") == host), "")
            sw = SwOS(host, user or "admin", password or "", scheme, fields=self.switch_cfg(sid).get("fields") or {})
            data = sw.read()  # raises SwOSError
        if not data["ports"]:
            if hasattr(sw, "close"):
                sw.close()
            raise SwOSError("connected to the switch but found no ports in its data -- open Switch probe")
        known = self.cfg.get("switches") or []
        sid = sid or next((c["id"] for c in known if c.get("host") == host), "") or \
            "sw{}".format(1 + max([int(c["id"][2:]) for c in known if c["id"][2:].isdigit()] or [0]))
        fields: Dict[str, Any] = {"host": host, "user": user or "admin", "scheme": scheme, "kind": kind}
        if name is not None:
            fields["name"] = name.strip()[:40]
        self._save_switch(sid, **fields)
        link = self.switches.setdefault(sid, SwitchLink(sid))
        self._stop_switch(link)
        link.stop = threading.Event()
        link.client, link.prev, link.topo_at = sw, {}, 0.0
        link.status.update({"state": "ok", "error": "", "last_ok": time.time(), "kind": detected})
        self._ingest_switch(link, data, time.time())
        threading.Thread(target=self._switch_poll, args=(link, link.stop), name="mcc-switch-" + sid, daemon=True).start()
        self.publish("status", self.status())
        return {"id": sid, "label": self.switch_label(sid), "ports": len(data["ports"]), "sys": data["sys"],
                "kind": detected}

    @staticmethod
    def _stop_switch(link: SwitchLink) -> None:
        link.stop.set()
        old, link.client = link.client, None
        if old is not None and hasattr(old, "close"):
            old.close()

    def disconnect_switch(self, sid: str) -> None:
        link = self.switches.get(sid)
        if link is None:
            raise KeyError(sid)
        self._stop_switch(link)
        link.status.update({"state": "off", "error": "", "kind": ""})
        link.ports = []
        self.publish("status", self.status())

    def remove_switch(self, sid: str) -> None:
        """Stop reading it and forget it (its address, user and the uplink you set). The switch isn't touched."""
        link = self.switches.pop(sid, None)
        if link is not None:
            self._stop_switch(link)
        lst = [c for c in self.cfg.get("switches") or [] if c["id"] != sid]
        for c in lst:  # another switch said it hangs off this one: back to working it out
            if (c.get("uplink") or {}).get("parent") == sid:
                c["uplink"] = {"parent": "", "port": "", "local_port": ""}
        self.cfg.update({"switches": lst})
        self.publish("status", self.status())

    def update_switch(self, sid: str, name: Optional[str] = None, uplink: Optional[Dict[str, Any]] = None,
                      fields: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if not self.switch_cfg(sid):
            raise KeyError(sid)
        patch: Dict[str, Any] = {}
        if name is not None:
            patch["name"] = str(name).strip()[:40]
        if uplink is not None:
            parent = str(uplink.get("parent") or "")
            if parent and parent != "router" and (parent == sid or not self.switch_cfg(parent)):
                raise ValueError("a switch can hang off the router or another of your switches")
            patch["uplink"] = {"parent": parent, "port": str(uplink.get("port") or "")[:40],
                               "local_port": str(uplink.get("local_port") or "")[:40]}
        if fields is not None:
            patch["fields"] = {str(k): v for k, v in fields.items()}
        self._save_switch(sid, **patch)
        return self.switch_cfg(sid)

    def switch_probe(self, sid: str) -> Dict[str, Any]:
        link = self.switches.get(sid)
        if link is None or link.client is None:
            raise KeyError(sid)
        return link.client.probe()

    # -- qBittorrent: active downloads, shown on the VPN page -------------------------------------
    def connect_qbt(self, host: str, user: str, password: str, scheme: str = "http", port: int = 0) -> Dict[str, Any]:
        host = host.strip()
        if not host:
            raise QbtError("qBittorrent address is required")
        client = Qbt(host, user, password, scheme, port or None)
        try:
            client.login()
            torrents = client.torrents_info()
        except QbtError as e:
            client.close()
            self.qbtlink.status.update({"state": "error", "error": str(e)})
            raise
        self.cfg.update({"qbt": {"host": host, "scheme": scheme, "port": port, "user": user}})
        link = self.qbtlink
        self._stop_qbt(link)
        link.stop = threading.Event()
        link.client = client
        with self.lock:
            parsed = qbtmod.rows(torrents)
            link.total = len(parsed)
            link.torrents = parsed[:qbtmod.LIST_CAP]
            link.status.update({"state": "ok", "error": "", "last_ok": time.time()})
        threading.Thread(target=self._qbt_poll, args=(link, link.stop), name="mcc-qbt", daemon=True).start()
        self.publish("status", self.status())
        return {"count": link.total}

    @staticmethod
    def _stop_qbt(link: QbtLink) -> None:
        link.stop.set()
        link.wake.set()
        old, link.client = link.client, None
        if old is not None:
            old.close()

    def disconnect_qbt(self) -> None:
        self._stop_qbt(self.qbtlink)
        self.qbtlink.status.update({"state": "off", "error": ""})
        self.qbtlink.torrents = []
        self.qbtlink.total = 0
        self.publish("status", self.status())

    def _qbt_poll(self, link: QbtLink, stop: threading.Event) -> None:
        while not stop.is_set() and not self._stop.is_set():
            client = link.client
            if client is None:
                break
            try:
                parsed = qbtmod.rows(client.torrents_info())
                if stop.is_set():
                    break
                with self.lock:
                    link.total = len(parsed)
                    link.torrents = parsed[:qbtmod.LIST_CAP]
                link.status.update({"state": "ok", "error": "", "last_ok": time.time()})
            except QbtError as e:
                link.status.update({"state": "error", "error": str(e)})
                if e.status in (401, 403):
                    # a stale password won't fix itself -- retrying hammers qBittorrent's login
                    # endpoint and risks it banning this address; wait for a fresh Connect instead
                    break
            except Exception as e:
                link.status.update({"state": "error", "error": "{}: {}".format(type(e).__name__, e)})
            link.wake.wait(max(1.0, float(self.cfg.get("poll.qbt_s") or 3)))
            link.wake.clear()

    def qbt_view(self) -> List[Dict[str, Any]]:
        with self.lock:
            return list(self.qbtlink.torrents)

    def set_torrents(self, hashes: List[str], pause: bool) -> None:
        link = self.qbtlink
        if link.client is None:
            raise QbtError("qBittorrent isn't connected")
        link.client.set_state("|".join(hashes), pause)
        link.wake.set()

    # -- Plex: active streams and connectivity, shown on the Plex page ---------------------------
    def connect_plex(self, host: str, token: str = "", scheme: str = "http", port: int = 0) -> Dict[str, Any]:
        host = host.strip()
        if not host:
            raise PlexError("Plex server address is required")
        client = Plex(host, token, scheme, port or None)
        try:
            ident = client.identity()
            sessions = client.sessions() if token else []
        except PlexError as e:
            client.close()
            self.plexlink.status.update({"state": "error", "error": str(e)})
            raise
        self.cfg.update({"plex": {"host": host, "scheme": scheme, "port": port}})
        self._start_plex(client)
        with self.lock:
            self.plexlink.sessions = plexmod.rows(sessions)
            self.plexlink.status.update({"state": "ok", "error": "", "last_ok": time.time(),
                                         "version": ident.get("version", "")})
        self.refresh_soon("plexnet")
        self.publish("status", self.status())
        return {"version": ident.get("version", ""), "streams": len(self.plexlink.sessions)}

    def _start_plex(self, client: Plex) -> None:
        """Starts the poll thread for an already-constructed client -- used both by Connect (which
        has already probed it) and by start() on a fresh boot (which hasn't: the first poll does)."""
        link = self.plexlink
        self._stop_plex(link)
        link.stop = threading.Event()
        link.fails = 0
        link.client = client
        link.status.update({"state": "connecting", "error": ""})
        threading.Thread(target=self._plex_poll, args=(link, link.stop), name="mcc-plex", daemon=True).start()

    @staticmethod
    def _stop_plex(link: PlexLink) -> None:
        link.stop.set()
        link.wake.set()
        old, link.client = link.client, None
        if old is not None:
            old.close()

    def disconnect_plex(self) -> None:
        self._stop_plex(self.plexlink)
        self.plexlink.status.update({"state": "off", "error": ""})
        self.plexlink.sessions = []
        self.cfg.update({"plex": {"host": ""}})  # so a restart doesn't bring it back on its own
        self.publish("status", self.status())

    def _plex_poll(self, link: PlexLink, stop: threading.Event) -> None:
        """/identity needs no token, so reachability is checked every tick regardless; streams need
        one. A few consecutive failures are required before the state flips to error -- one slow
        reply over a 6 s timeout on a 5 s poll shouldn't read as "Plex is down"."""
        while not stop.is_set() and not self._stop.is_set():
            client = link.client
            if client is None:
                break
            try:
                ident = client.identity()
            except Exception as e:
                link.fails += 1
                with self.lock:
                    link.sessions = []
                if link.fails >= 3:
                    link.status.update({"state": "error", "error": str(e)})
                    self.plex_events.note("server", "error", "Plex became unreachable: {}".format(e))
                link.wake.wait(max(1.0, float(self.cfg.get("poll.plex_s") or 5)))
                link.wake.clear()
                continue
            link.fails = 0
            sessions, token_error = [], ""
            if client.token:
                try:
                    sessions = plexmod.rows(client.sessions())
                except PlexError as e:
                    if e.status == 401:
                        client.token = ""  # stale token: keep the free /identity probe running
                        token_error = "the token was rejected -- reconnect in Setup to see active streams again"
                    else:
                        token_error = str(e)
                except Exception as e:
                    token_error = str(e)
            if stop.is_set():
                break
            with self.lock:
                link.sessions = sessions
            link.status.update({"state": "ok", "error": token_error, "last_ok": time.time(),
                                "version": ident.get("version", link.status.get("version", ""))})
            # note() itself dedupes against the last recorded value, so this only actually logs a
            # change -- including a recovery after Connect wrote "ok" directly, skipping this loop
            self.plex_events.note("server", "ok", "Plex is reachable")
            link.wake.wait(max(1.0, float(self.cfg.get("poll.plex_s") or 5)))
            link.wake.clear()

    def plex_view(self) -> List[Dict[str, Any]]:
        with self.lock:
            return list(self.plexlink.sessions)

    def plex_connections(self, traffic_source: str, now: float) -> List[Dict[str, Any]]:
        """Who is actually reaching the Plex port right now, from the router's own connection table
        or flow records -- works with no Plex credentials at all, which is what matters when Plex
        itself can't be reached."""
        host = (self.cfg.get("plex.host") or "").strip()
        pairs = (self.traffic.conn_pairs if traffic_source == "conntrack"
                else self.traffic.flow_pairs(now) if traffic_source == "flows" else {})
        out = []
        for p in pairs.values():
            if p.get("port") != plexmod.DEFAULT_PORT or (host and p.get("local") != host):
                continue
            remote = p["remote"]
            lan = self.is_lan(remote)
            out.append({"remote": remote, "name": self.name_of(remote), "proto": p["proto"], "dir": p["dir"],
                        "via": p.get("via", ""), "up": p["up"], "down": p["down"], "conns": p["conns"],
                        "lan": lan, "geo": None if lan else self.geo.locate(remote)})
        out.sort(key=lambda c: -(c["up"] + c["down"]))
        return out[:40]

    def plexnet_status(self) -> Dict[str, Any]:
        """Router-side Plex connectivity, independent of whether Plex itself answers: the dst-nat
        rule that forwards 32400 in, and the DDNS/back-to-home state that lets the outside world
        find this router at all."""
        with self.lock:
            return dict(self._plexnet)

    def _poll_plex_net(self, ros: RouterOS, now: float) -> None:
        plex_host = (self.cfg.get("plex.host") or "").strip()
        out: Dict[str, Any] = {"checked_at": now}
        try:
            cloud = ros.get("/ip/cloud") or {}
            out["ddns_enabled"] = to_bool(cloud.get("ddns-enabled"))
            out["ddns_status"] = cloud.get("status", "")
            out["public_address"] = cloud.get("public-address", "")
            # back-to-home-vpn is "enabled"/"disabled", not RouterOS's usual true/false -- to_bool
            # would read every value (including "enabled") as false
            out["bth_enabled"] = str(cloud.get("back-to-home-vpn", "")).strip().lower() == "enabled"
            out["bth_status"] = cloud.get("vpn-status", "")
        except RouterOSError as e:
            out["cloud_error"] = str(e)
        try:
            leases = ros.get_list("/ip/dhcp-client")
        except RouterOSError:
            leases = []
        wan = self.wan_ifaces()
        out["dhcp_address"] = next((r.get("address", "").split("/")[0] for r in leases
                                    if r.get("interface") in wan and r.get("address")), "")
        out["ddns_mismatch"] = bool(out.get("dhcp_address") and out.get("public_address")
                                    and out["dhcp_address"] != out["public_address"])
        try:
            nat = ros.get_list("/ip/firewall/nat")
        except RouterOSError:
            nat = []
        rule = next((r for r in nat if r.get("action") == "dst-nat" and
                    (str(r.get("dst-port", "")) == str(plexmod.DEFAULT_PORT) or
                     "plex" in (r.get("comment") or "").lower())), None)
        if rule is None:
            out["nat"] = "missing"
        elif to_bool(rule.get("disabled")):
            out["nat"] = "disabled"
        elif plex_host and rule.get("to-addresses", "").split("/")[0] != plex_host:
            out["nat"] = "wrong-target"
        else:
            out["nat"] = "ok"
        out["nat_rule"] = {"comment": rule.get("comment", ""), "to_addresses": rule.get("to-addresses", ""),
                           "in_interface_list": rule.get("in-interface-list", "")} if rule else None
        with self.lock:
            self._plexnet = out
        self.plex_events.note("nat", out["nat"], "Plex port forward: {}".format(out["nat"]))
        self.plex_events.note("ddns", "{}|{}".format(out.get("ddns_status", ""), out.get("ddns_mismatch", "")),
                              "DDNS: {}{}".format(out.get("ddns_status") or "unknown",
                                                   " (public address no longer matches the WAN's DHCP address)"
                                                   if out.get("ddns_mismatch") else ""))
        self.plex_events.note("bth", out.get("bth_status", ""), "Back to Home VPN: {}".format(out.get("bth_status") or "unknown"))
        if out.get("public_address"):
            self.plex_events.note("public_address", out["public_address"],
                                  "Router's public address is now {}".format(out["public_address"]))

    # ------------------------------------------------------------------------------------------
    # knowledge used by the other modules
    # ------------------------------------------------------------------------------------------
    def lan_nets(self) -> List[Any]:
        return parse_networks(self.cfg.get("lan_networks") or [])

    def never_block_nets(self) -> List[Any]:
        return parse_networks(self.cfg.get("never_block") or [])

    def is_lan(self, ip: str) -> bool:
        o = ip_obj(ip)
        if o is None:
            return False
        return in_networks(o, self.lan_nets()) or is_local_scope(o)

    def name_of(self, ip: str) -> str:
        return self.ip_names.get(ip) or self.dns_names.get(ip) or self.name_memory.get(ip)

    def names_of(self, ip: str) -> List[str]:
        """Every name for an address: what a device looked up (the start of a CNAME chain) as well as the CDN
        host it ended on, so www.netflix.com -> d1.cloudfront.net is still seen as Netflix."""
        out = list(self.dns_chains.get(ip) or self.name_memory.chain(ip))
        n = self.name_of(ip)
        if n and n not in out:
            out.append(n)
        return out

    # -- pinned devices: always on the map, first in the lists ------------------------------------
    def pinned(self) -> Dict[str, Dict[str, Any]]:
        """Current address -> pin (a LAN device's pin follows its MAC to a new address)."""
        devs = self.devices
        return self.pins.resolve(lambda mac: (devs.get(mac) or {}).get("ip") or None)

    def pins_list(self) -> List[Dict[str, Any]]:
        return sorted(({**x, "name": self.name_of(ip) or x.get("name", ""), "lan": self.is_lan(ip)}
                       for ip, x in self.pinned().items()), key=lambda x: x.get("added", 0))

    def set_pin(self, ip: str, pinned: bool) -> List[Dict[str, Any]]:
        lan = self.is_lan(ip)
        dev = next((d for d in self.devices.values() if d.get("ip") == ip), None) if lan else None
        if self.pins.set(ip, pinned, mac=(dev or {}).get("mac", ""), name=self.name_of(ip), lan=lan):
            self.publish("pins", self.pins_list())
        return self.pins_list()

    def mcc_ip(self) -> str:
        adv = (self.cfg.get("collectors.advertise_ip") or "").strip()
        if adv:
            return adv
        if not self._mcc_ip and self.router_host_ip:
            self._mcc_ip = local_ip_toward(self.router_host_ip)
        return self._mcc_ip

    def collector_port(self, kind: str) -> int:
        return (self.flow_col if kind == "flow" else self.syslog_col).port

    def wan_ifaces(self) -> Set[str]:
        configured = set(self.cfg.get("wan.interfaces") or [])
        # a VPN's own default route (in its routing table) doesn't make the tunnel a WAN: its traffic is
        # already counted on the real WAN, encrypted
        return configured or (set(self._wan) - self.vpn_ifaces())

    # -- VPN tunnels -------------------------------------------------------------------------------
    def vpn_ifaces(self) -> Set[str]:
        configured = {str(x).strip() for x in self.cfg.get("vpn.interfaces") or [] if str(x).strip()}
        if configured:
            return configured
        return {n for n, i in list(self.ifaces.items()) if i.get("type") in VPN_TYPES}

    def _path_of(self, direction: str, src: str, dst: str, reply_dst: str) -> str:
        """The router interface a connection used: the interface owning the address it was NAT'd to
        (outbound), or the one it arrived at (inbound); else a tunnel whose own subnet holds the far end."""
        if direction == "out" and reply_dst and reply_dst != src:
            return self.addr_iface.get(reply_dst, "")
        if direction == "in":
            hit = self.addr_iface.get(dst, "")
            if hit:
                return hit
        far = dst if direction == "out" else src
        o = ip_obj(far)
        if o is not None:
            vpn = self.vpn_ifaces()
            for iface, net in self.router_nets:
                if iface in vpn and o.version == net.version and o in net:
                    return iface
        return ""

    def _segment_of(self, ip: str) -> str:
        """The router interface whose network holds this address (bridge, vlan20-iot ...); "" if none."""
        o = ip_obj(ip)
        best, plen = "", -1
        if o is None:
            return best
        for iface, net in self.router_nets:
            if o.version == net.version and o in net and net.prefixlen > plen:
                best, plen = iface, net.prefixlen
        return best

    def vpn_status(self, now: Optional[float] = None) -> Dict[str, Any]:
        """Each tunnel: up / down / stale (WireGuard: no recent handshake) / disabled, with its peers."""
        stale_s = float(self.cfg.get("detect.vpn_handshake_s") or 300)
        tunnels = []
        with self.lock:
            ifaces = dict(self.ifaces)
            peers = list(self.vpn_peers)
            addrs = dict(self.addr_iface)
        for name in sorted(self.vpn_ifaces()):
            i = ifaces.get(name, {})
            mine = [p for p in peers if p.get("interface") == name]
            hs = [p["handshake_s"] for p in mine if p.get("handshake_s") is not None]
            if not i:
                status = "missing"
            elif i.get("disabled"):
                status = "disabled"
            elif not i.get("running"):
                status = "down"
            elif mine and (not hs or min(hs) > stale_s):
                status = "stale"
            else:
                status = "up"
            ep = next((p["endpoint"] for p in mine if p.get("endpoint")), "")
            tunnels.append({"name": name, "type": i.get("type", ""), "kind": VPN_TYPES.get(i.get("type", ""), "Tunnel"),
                            "status": status, "rx_bps": i.get("rx_bps", 0.0), "tx_bps": i.get("tx_bps", 0.0),
                            "comment": i.get("comment", ""), "addresses": sorted(a for a, n in addrs.items() if n == name),
                            "endpoint": ep, "endpoint_geo": self.geo.locate(ep) if ep else None,
                            "handshake_s": min(hs) if hs else None, "peers": mine})
        return {"tunnels": tunnels, "configured": bool(self.cfg.get("vpn.interfaces")),
                "required": list(self.cfg.get("vpn.required") or [])}

    def _poll_vpn(self, ros: RouterOS, now: float) -> None:
        peers: List[Dict[str, Any]] = []
        vpn = self.vpn_ifaces()
        if any(self.ifaces.get(n, {}).get("type") in ("wg", "wireguard") for n in vpn):
            try:
                rows = ros.get_list("/interface/wireguard/peers")
            except RouterOSError:
                rows = []
            for r in rows:
                if r.get("interface") not in vpn:
                    continue
                hs = r.get("last-handshake")
                peers.append({"interface": r.get("interface"), "name": r.get("name") or r.get("comment") or "",
                              "endpoint": r.get("current-endpoint-address") or r.get("endpoint-address") or "",
                              "port": to_int(r.get("current-endpoint-port") or r.get("endpoint-port")),
                              "handshake_s": parse_duration(hs) if hs else None,
                              "rx": to_int(r.get("rx")), "tx": to_int(r.get("tx")),
                              "allowed": r.get("allowed-address", ""), "disabled": to_bool(r.get("disabled"))})
        with self.lock:
            self.vpn_peers = peers
        self.detector.on_vpn(self.vpn_status(now)["tunnels"], now)

    def protected_ips(self) -> Dict[str, str]:
        p: Dict[str, str] = {}
        for g in self.gateways:
            p[g] = "it is your Internet gateway; blocking it takes the whole network offline"
        for a in self.router_addrs:
            p[a] = "it is one of the router's own addresses"
        if self.router_host_ip:
            p[self.router_host_ip] = "it is the router MCC manages"
        me = self.mcc_ip()
        if me:
            p[me] = "it is the machine MCC runs on"
        return p

    def mgmt_ifaces(self) -> Dict[str, str]:
        """Router interfaces MCC's own management traffic depends on."""
        out: Dict[str, str] = {}
        me = ip_obj(self.mcc_ip())
        rh = ip_obj(self.router_host_ip)
        for iface, net in self.router_nets:
            if (me is not None and me.version == net.version and me in net) or \
                    (rh is not None and str(rh) in self.router_addrs and rh.version == net.version and rh in net):
                out[iface] = "MCC reaches the router through {}".format(iface)
        mac = next((d["mac"] for d in self.devices.values() if d.get("ip") == self.mcc_ip()), "")
        if mac:
            port = self.devices[mac].get("port")
            if port:
                out[port] = "this machine ({}) is plugged into {}".format(self.mcc_ip(), port)
        return out

    def _allowed(self, sender: str) -> bool:
        if sender == self.router_host_ip or sender in self.router_addrs:
            return True
        if sender in (self.cfg.get("collectors.accept_from") or []):
            return True
        return False

    # ------------------------------------------------------------------------------------------
    # collectors
    # ------------------------------------------------------------------------------------------
    def _on_flow(self, data: bytes, sender: str) -> None:
        flows = self.flow_parser.parse(data, sender)
        now = time.time()
        with self.lock:
            self.flow_records += len(flows)
            self._flow_rate.append((now, len(flows)))
            seen = []
            for f in flows:
                g = self.traffic.ingest_flow(f, now)
                if g is not None:
                    self.detector.on_flow(g, now)
                    seen.append(g)
        if seen and self.traffic.source(now) != "conntrack":  # the connection table already covers it
            self.fingerprints.observe(self.mac_of, [_flow_conn(g) for g in seen], self.name_of, now,
                                      self.router_addrs)

    def _on_syslog(self, data: bytes, sender: str) -> None:
        topics, msg = split_syslog(data)
        self.syslog_at = time.time()
        self._ingest_log("syslog", topics, msg, "", detect=True)

    def _ingest_log(self, source: str, topics: str, msg: str, when: str, detect: bool) -> None:
        info = classify(topics, msg)
        now = time.time()
        with self.lock:
            self.log_seq += 1
            entry = {"seq": self.log_seq, "ts": now, "time": when, "source": source, "topics": topics,
                     "level": level_of(topics) if topics else ("fw" if info["kind"] == "fw" else "info"),
                     "kind": info["kind"], "msg": msg}
            if info["kind"] in ("fw", "login_fail", "login_ok"):
                entry["ip"] = info.get("src", "")
            self.logs.append(entry)
            self._log_pending.append(entry)
            if not detect:
                return
            if info["kind"] == "fw":
                self.detector.on_fw(info, now)
            elif info["kind"] in ("login_fail", "login_ok"):
                self.detector.on_login(info["src"], info["user"], info["via"], info["kind"] == "login_ok", now)

    # ------------------------------------------------------------------------------------------
    # pollers
    # ------------------------------------------------------------------------------------------
    def _run_tasks(self, tasks: List[Tuple[str, Callable[[], float], Callable[[RouterOS, float], None]]],
                   which: str) -> None:
        next_at: Dict[str, float] = {}
        while not self._stop.is_set():
            ros = self.ros if which == "fast" else self._ros_slow
            if ros is None:
                self._wake.wait(0.5)
                self._wake.clear()
                continue
            now = time.time()
            for name, every, fn in tasks:
                if self._stop.is_set() or (self.ros is None):
                    break
                forced = name in self._force
                if now < next_at.get(name, 0) and not forced:
                    continue
                self._force.discard(name)
                try:
                    fn(ros, now)
                    self.router_status["tasks"][name] = ""
                    if name == "fast":
                        self.router_status.update({"state": "ok", "error": "", "last_ok": now})
                except CertificateChanged as e:
                    self.router_status.update({"state": "error", "error": str(e)})
                    self.disconnect_router()
                    self.router_status.update({"state": "error", "error": str(e)})
                    break
                except RouterOSError as e:
                    self.router_status["tasks"][name] = str(e)
                    if e.status == 401:
                        self.router_status.update({"state": "error", "error": str(e)})
                        self.disconnect_router()
                        self.router_status.update({"state": "error", "error": str(e)})
                        break
                    if name == "fast":
                        self.router_status.update({"state": "error", "error": str(e)})
                except Exception as e:  # keep polling whatever one table does
                    self.router_status["tasks"][name] = "{}: {}".format(type(e).__name__, e)
                next_at[name] = now + max(0.5, float(every()))
            self._wake.wait(0.25)
            self._wake.clear()

    def _fast_loop(self) -> None:
        p = lambda k: (lambda: self.cfg.get("poll." + k))  # noqa: E731
        self._run_tasks([("fast", p("router_s"), self._poll_fast), ("health", lambda: 10, self._poll_health)], "fast")

    def _slow_loop(self) -> None:
        p = lambda k: (lambda: self.cfg.get("poll." + k))  # noqa: E731
        self._run_tasks([("meta", lambda: 60, self._poll_meta), ("conns", p("conns_s"), self._poll_conns),
                         ("log", p("log_s"), self._poll_log), ("devices", p("devices_s"), self._poll_devices),
                         ("dns", p("dns_s"), self._poll_dns), ("vpn", lambda: 10, self._poll_vpn),
                         ("vlanconf", lambda: 60, self._poll_vlanconf),
                         ("plexnet", p("plexnet_s"), self._poll_plex_net),
                         ("advisor", lambda: REFRESH_S, self._poll_advisor)], "slow")

    def _poll_advisor(self, ros: RouterOS, now: float) -> None:
        # Needs a few minutes of rates behind it before "the line is busy" means anything, so the first
        # read waits for the first meta poll (gateways, WAN) to have landed.
        if self.router_addrs:
            self.advisor.refresh(ros, now)

    def _poll_fast(self, ros: RouterOS, now: float) -> None:
        res = ros.get("/system/resource") or {}
        rows = ros.get_list("/interface", {".proplist": ".id,name,type,running,disabled,rx-byte,tx-byte,"
                                                        "rx-packet,tx-packet,rx-error,tx-error,rx-drop,tx-drop,"
                                                        "comment,mac-address,link-downs,last-link-up-time"})
        total = to_int(res.get("total-memory"))
        free = to_int(res.get("free-memory"))
        cpu = to_float(res.get("cpu-load"))
        with self.lock:
            self.router_info.update({
                "board": res.get("board-name", ""), "version": res.get("version", ""),
                "arch": res.get("architecture-name", ""), "cpu": cpu, "cpu_count": to_int(res.get("cpu-count"), 1),
                "uptime": res.get("uptime", ""), "uptime_s": parse_duration(res.get("uptime", "")),
                "mem_total": total, "mem_used": max(0, total - free),
                "hdd_total": to_int(res.get("total-hdd-space")), "hdd_free": to_int(res.get("free-hdd-space"))})
            self.health_hist.append((now, cpu, (total - free) * 100.0 / total if total else 0.0))
            seen = set()
            wan = self.wan_ifaces()
            for r in rows:
                name = r.get("name", "")
                if not name:
                    continue
                seen.add(name)
                rx, tx = to_int(r.get("rx-byte")), to_int(r.get("tx-byte"))
                prev = self._if_prev.get(name)
                rx_bps = tx_bps = 0.0
                if prev and now > prev[0] and rx >= prev[1] and tx >= prev[2]:
                    dt = now - prev[0]
                    rx_bps, tx_bps = (rx - prev[1]) * 8 / dt, (tx - prev[2]) * 8 / dt
                self._if_prev[name] = (now, rx, tx)
                if prev:
                    self.iface_hist[name].append((now, rx_bps, tx_bps))
                self.ifaces[name] = {
                    "id": r.get(".id"), "name": name, "type": r.get("type", ""), "comment": r.get("comment", ""),
                    "running": to_bool(r.get("running")), "disabled": to_bool(r.get("disabled")),
                    "rx_bps": rx_bps, "tx_bps": tx_bps, "rx_bytes": rx, "tx_bytes": tx,
                    "rx_err": to_int(r.get("rx-error")), "tx_err": to_int(r.get("tx-error")),
                    "rx_drop": to_int(r.get("rx-drop")), "tx_drop": to_int(r.get("tx-drop")),
                    "mac": r.get("mac-address", ""), "link_downs": to_int(r.get("link-downs")),
                    "wan": name in wan}
            for gone in set(self.ifaces) - seen:
                del self.ifaces[gone]
            states = {n: {"up": i["running"], "disabled": i["disabled"]} for n, i in self.ifaces.items()
                      if i["type"] in ("ether", "wlan", "wifi", "vlan", "pppoe-out", "lte", "sfp", "") or
                      n.startswith(("ether", "sfp", "combo", "wlan", "wifi", "qsfp"))}
        self.detector.on_links("router", states, now)
        self.detector.on_health(cpu, self.router_info.get("temp"), now)

    def _poll_health(self, ros: RouterOS, now: float) -> None:
        try:
            h = ros.get("/system/health")
        except RouterOSError as e:
            if e.status in (400, 404):
                return
            raise
        vals: Dict[str, float] = {}
        if isinstance(h, list):
            for row in h:
                if isinstance(row, dict) and row.get("name"):
                    vals[row["name"]] = to_float(row.get("value"))
        elif isinstance(h, dict):
            vals = {k: to_float(v) for k, v in h.items() if not k.startswith(".")}
        temp = next((vals[k] for k in ("cpu-temperature", "temperature", "board-temperature1", "sfp-temperature")
                     if k in vals), None)
        with self.lock:
            self.router_info.update({"temp": temp, "voltage": vals.get("voltage"),
                                     "health": {k: v for k, v in vals.items()}})

    def _poll_meta(self, ros: RouterOS, now: float) -> None:
        ident = ros.get("/system/identity") or {}
        addrs, nets, owner = set(), [], {}
        for base in ("/ip/address", "/ipv6/address"):
            try:
                rows = ros.get_list(base)
            except RouterOSError:
                continue
            for r in rows:
                a = r.get("address", "")
                if not a:
                    continue
                try:
                    iface = ipaddress.ip_interface(a)
                except ValueError:
                    continue
                addrs.add(str(iface.ip))
                owner[str(iface.ip)] = r.get("interface", "")
                nets.append((r.get("interface", ""), iface.network))
        gws, wan = set(), set()
        try:
            for r in ros.get_list("/ip/route", {"dst-address": "0.0.0.0/0"}):
                if r.get("routing-table", "main") != "main":
                    continue  # e.g. a VPN's own table: policy routing, not the router's Internet uplink
                if to_bool(r.get("active", "true")) or r.get("active") is None:
                    gw = str(r.get("immediate-gw") or r.get("gateway") or "")
                    ip, _, ifn = gw.partition("%")
                    if ip_obj(ip):
                        gws.add(ip)
                    if ifn:
                        wan.add(ifn)
        except RouterOSError:
            pass
        try:
            for m in ros.get_list("/interface/list/member"):
                if m.get("list") == "WAN" and m.get("interface"):
                    wan.add(m["interface"])
        except RouterOSError:
            pass
        bridge_fw, bridge_ports = self._read_bridge(ros)
        with self.lock:
            self.bridge_fw, self.bridge_ports = bridge_fw, bridge_ports
            self.router_info["identity"] = ident.get("name", self.router_info.get("identity", ""))
            self.router_addrs, self.router_nets, self.gateways, self._wan = addrs, nets, gws, wan
            self.addr_iface = owner
        self._refresh_entries()

    @staticmethod
    def _read_bridge(ros: RouterOS) -> Tuple[Optional[bool], Dict[str, Dict[str, Any]]]:
        fw: Optional[bool] = None
        ports: Dict[str, Dict[str, Any]] = {}
        try:
            bs = ros.get("/interface/bridge/settings") or {}
            if isinstance(bs, list):
                bs = bs[0] if bs else {}
            if "use-ip-firewall" in bs:
                fw = to_bool(bs["use-ip-firewall"])
        except RouterOSError:
            pass
        try:
            for r in ros.get_list("/interface/bridge/port"):
                if r.get("interface") and not to_bool(r.get("disabled")) and not to_bool(r.get("inactive")):
                    # hw-offload is what the switch chip actually does; hw is only what was asked for
                    hw = r.get("hw-offload") if r.get("hw-offload") is not None else r.get("hw")
                    ports[r["interface"]] = {"id": r.get(".id", ""), "bridge": r.get("bridge", ""), "hw": to_bool(hw)}
        except RouterOSError:
            pass
        return fw, ports

    def _refresh_entries(self) -> None:
        entries = self.actions.entries()
        with self.lock:
            self.entries = entries
            self.blocked = {e["ip"] for e in entries if e["list"] == BLOCK_LIST}

    def _poll_conns(self, ros: RouterOS, now: float) -> None:
        rows = ros.get_list("/ip/firewall/connection", {
            ".proplist": ".id,src-address,dst-address,reply-src-address,reply-dst-address,protocol,orig-bytes,"
                         "repl-bytes,orig-rate,repl-rate,tcp-state"})
        with self.lock:
            conns = self.traffic.ingest_conns(rows, now)
        self.detector.on_conns(conns, now)
        self.fingerprints.observe(self.mac_of, conns, self.name_of, now, self.router_addrs)
        required = set(self.cfg.get("vpn.required") or [])
        if required:
            vpn = self.vpn_ifaces()
            # path known (NAT'd to an interface address) and not a tunnel: it got out directly
            bypass = [c for c in conns if c["local"] in required and c["dir"] != "lan" and c["via"] and c["via"] not in vpn]
            if bypass:
                self.detector.on_vpn_bypass(bypass, now)
        if "meta" in self._force or now - getattr(self, "_entries_at", 0) > 15:
            self._entries_at = now
            self._refresh_entries()

    def _poll_log(self, ros: RouterOS, now: float) -> None:
        rows = ros.get_list("/log", {".proplist": ".id,time,topics,message"})
        if not rows:
            return

        def num(r: Dict[str, Any]) -> int:
            try:
                return int(str(r.get(".id", "")).lstrip("*"), 16)
            except ValueError:
                return 0

        ids = [num(r) for r in rows]
        top = max(ids)
        first = self._last_log_id < 0
        start = self._last_log_id
        if not first and top < start:
            start = -1  # the router rebooted and its log ids started over
        syslog_live = time.time() - self.syslog_at < 120
        new = [(i, r) for i, r in zip(ids, rows) if i > start]
        if first:
            new = new[-200:]  # some history for the screen, but don't alert on the past
        for _, r in new:
            topics = r.get("topics", "")
            if syslog_live and set(topics.split(",")) & {"firewall", "critical", "interface"}:
                continue  # syslog already delivered it
            self._ingest_log("router", topics, r.get("message", ""), r.get("time", ""), detect=not first)
        self._last_log_id = top

    def _poll_devices(self, ros: RouterOS, now: float) -> None:
        leases, arp, hosts = [], [], []
        try:
            leases = ros.get_list("/ip/dhcp-server/lease")  # incl. class-id (DHCP option 60) where reported
        except RouterOSError:
            pass
        arp = ros.get_list("/ip/arp")
        try:
            hosts = ros.get_list("/interface/bridge/host")
        except RouterOSError:
            pass
        port_of = {}
        for h in hosts:
            if not to_bool(h.get("local")) and h.get("mac-address"):
                port_of[h["mac-address"].upper()] = h.get("on-interface") or h.get("interface", "")
        devs: Dict[str, Dict[str, Any]] = {}
        for l in leases:
            mac = (l.get("mac-address") or l.get("active-mac-address") or "").upper()
            if not mac:
                continue
            devs[mac] = {"mac": mac, "ip": l.get("active-address") or l.get("address", ""),
                         "name": l.get("comment") or l.get("host-name") or "", "hostname": l.get("host-name", ""),
                         "class_id": l.get("class-id", ""), "dhcp": True, "status": l.get("status", ""), "static": not to_bool(l.get("dynamic")),
                         "last_seen": l.get("last-seen", ""), "iface": ""}
        for a in arp:
            mac = (a.get("mac-address") or "").upper()
            ip = a.get("address", "")
            if not mac or not ip:
                continue
            d = devs.setdefault(mac, {"mac": mac, "ip": ip, "name": a.get("comment", ""), "hostname": "",
                                      "class_id": "", "dhcp": False, "status": a.get("status", "") or "arp",
                                      "static": not to_bool(a.get("dynamic")), "last_seen": "", "iface": ""})
            d["iface"] = a.get("interface", "")
            if not d.get("ip"):
                d["ip"] = ip
        neighbors = self._optional_table(ros, "/ip/neighbor", now)
        nb_mac = {(n.get("mac-address") or "").upper(): n for n in neighbors if n.get("mac-address")}
        nb_ip = {n.get("address"): n for n in neighbors if n.get("address")}
        wifi: Dict[str, Dict[str, Any]] = {}
        for path in WIFI_TABLES:
            for r in self._optional_table(ros, path, now):
                mac = (r.get("mac-address") or "").upper()
                if mac:
                    wifi.setdefault(mac, {"interface": r.get("interface", ""), "ssid": r.get("ssid", ""),
                                          "band": r.get("band", ""),
                                          "signal": r.get("signal") or r.get("signal-strength") or r.get("rx-signal") or ""})
        wifi_ifaces = {n for n, i in list(self.ifaces.items()) if i.get("type") in ("wlan", "wifi", "wifiwave2", "cap")}
        self.neighbors = neighbors
        autos: Dict[str, Dict[str, Any]] = {}
        for mac, d in devs.items():
            d["port"] = port_of.get(mac, "")
            w = wifi.get(mac) or ({"interface": d["port"]} if d["port"] in wifi_ifaces else None)
            nb = nb_mac.get(mac) or nb_ip.get(d.get("ip"))
            d["vendor"] = self.vendors.lookup(mac)
            auto = identify(d, d["vendor"], self.fingerprints.hints(mac), nb, w)
            autos[mac] = auto
            d["identity"] = apply_override(auto, self.overrides.get(mac))
        names = {d["ip"]: d["name"] for d in devs.values() if d.get("ip") and d.get("name")}
        with self.lock:
            self.devices = devs
            self.ident_auto = autos
            self.mac_of = {d["ip"]: mac for mac, d in devs.items() if d.get("ip")}
            self.ip_names = names
        self.name_memory.remember("device", names, now)
        self.detector.on_devices(list(devs.values()), now)

    def _optional_table(self, ros: RouterOS, path: str, now: float) -> List[Dict[str, Any]]:
        """A table only some routers have (a package, or a menu of a newer version): [] when it's missing."""
        if now < self._table_off.get(path, 0):
            return []
        try:
            return ros.get_list(path)
        except RouterOSError:
            self._table_off[path] = now + RETRY_TABLE_S
            return []

    def identify_mac(self, mac: str) -> Dict[str, Any]:
        """What MCC knows about a MAC: its vendor, and its identity if it's on the network."""
        mac = ":".join(normalise_mac(mac)[i:i + 2] for i in range(0, 12, 2))
        vendor = self.vendors.lookup(mac)
        dev = self.devices.get(mac)
        ident = dev["identity"] if dev and dev.get("identity") else apply_override(
            identify({"mac": mac}, vendor, self.fingerprints.hints(mac)), self.overrides.get(mac))
        return {"mac": mac, "vendor": vendor, "device": dev, "identity": ident}

    def set_identity(self, mac: str, kind: str = "", label: str = "", brand: str = "", os: str = "",
                     model: str = "", reset: bool = False) -> Dict[str, Any]:
        """Say what a device is (or hand it back to MCC's guess). Takes effect at once, and survives restarts."""
        mac = ":".join(normalise_mac(mac)[i:i + 2] for i in range(0, 12, 2)).upper()
        if reset:
            self.overrides.clear(mac)
        else:
            self.overrides.set(mac, kind, label, brand, os, model)
        with self.lock:
            dev = self.devices.get(mac)
            auto = self.ident_auto.get(mac)
            if dev is not None and auto is not None:
                dev["identity"] = apply_override(auto, self.overrides.get(mac))
        return self.identify_mac(mac)

    def _poll_vlanconf(self, ros: RouterOS, now: float) -> None:
        snap = vlanconf.collect(ros)  # network I/O: outside the lock
        with self.lock:
            self.vlan_conf = snap

    def _poll_dns(self, ros: RouterOS, now: float) -> None:
        rows: List[Dict[str, Any]] = []
        for path in ("/ip/dns/cache/all", "/ip/dns/cache"):  # "all" also lists the CNAME records that link a CDN name to the name asked for
            try:
                rows = ros.get_list(path)
            except RouterOSError:
                continue
            if rows:
                break
        if not rows:
            return
        names: Dict[str, str] = {}
        direct: Dict[str, List[str]] = {}  # address -> names with an A/AAAA record for it
        alias_of: Dict[str, List[str]] = {}  # CNAME target -> the names that point at it
        for r in rows:
            kind = r.get("type", "A")
            name = (r.get("name") or "").rstrip(".").lower()
            data = (r.get("data") or r.get("address") or "").rstrip(".")
            if not name:
                continue
            if kind in ("A", "AAAA") and ip_obj(data):
                names[data] = r["name"].rstrip(".")
                direct.setdefault(data, []).append(name)
            elif kind == "CNAME" and data:
                alias_of.setdefault(data.lower(), []).append(name)
        chains: Dict[str, List[str]] = {}
        for ip, heads in direct.items():
            seen: List[str] = []
            todo = list(heads)
            while todo and len(seen) < 12:  # a CNAME chain is a few hops; the cap guards against loops
                n = todo.pop(0)
                if n not in seen:
                    seen.append(n)
                    todo.extend(alias_of.get(n, []))
            if len(seen) > 1:
                chains[ip] = list(reversed(seen))  # the name a device asked for first
        with self.lock:
            self.dns_names = names
            self.dns_chains = chains
        self.name_memory.remember("dns", names, now)
        self.name_memory.remember("chain", {ip: " ".join(c) for ip, c in chains.items()}, now)

    def _switch_poll(self, link: SwitchLink, stop: threading.Event) -> None:
        while not stop.is_set() and not self._stop.is_set():
            sw = link.client
            if sw is None:
                break
            now = time.time()
            try:
                data = sw.read()
                if stop.is_set():
                    break
                self._ingest_switch(link, data, now)
                link.status.update({"state": "ok", "error": "", "last_ok": now})
                if now - link.topo_at >= link.TOPO_EVERY and hasattr(sw, "topology"):
                    link.topo_at = now
                    link.topo = sw.topology()
                if now - link.vlan_at >= link.VLAN_EVERY and hasattr(sw, "vlan_config"):
                    link.vlan_at = now
                    try:
                        link.vlan, link.vlan_error = sw.vlan_config(), ""
                    except RouterOSError as e:  # optional data: a refusal here must not mark the switch as failed
                        link.vlan_error = str(e)
            except (SwOSError, RouterOSError) as e:
                link.status.update({"state": "error", "error": str(e)})
            except Exception as e:
                link.status.update({"state": "error", "error": "{}: {}".format(type(e).__name__, e)})
            stop.wait(max(1.0, float(self.cfg.get("poll.switch_s") or 5)))

    def _ingest_switch(self, link: SwitchLink, data: Dict[str, Any], now: float) -> None:
        ports = []
        for p in data.get("ports", []):
            n = p["n"]
            rx_bps, tx_bps = p.get("rx_rate_bps"), p.get("tx_rate_bps")
            if rx_bps is None and p.get("rx_bytes") is not None and p.get("tx_bytes") is not None:
                prev = link.prev.get(n)
                rx_bps = tx_bps = None
                if prev and now > prev[0] and p["rx_bytes"] >= prev[1] and p["tx_bytes"] >= prev[2]:
                    dt = now - prev[0]
                    rx_bps, tx_bps = (p["rx_bytes"] - prev[1]) * 8 / dt, (p["tx_bytes"] - prev[2]) * 8 / dt
                link.prev[n] = (now, p["rx_bytes"], p["tx_bytes"])
            q = dict(p)
            q["rx_bps"], q["tx_bps"] = rx_bps, tx_bps
            if rx_bps is not None:
                link.hist[n].append((now, rx_bps, tx_bps or 0.0))
            ports.append(q)
        with self.lock:
            link.ports = ports
            link.sys = data.get("sys", {})
        self.detector.on_links("switch", {p["name"] or str(p["n"]): {"up": bool(p.get("link")),
                                                                    "disabled": p.get("enabled") is False}
                                          for p in ports if p.get("link") is not None}, now,
                               where=link.id, label=self.switch_label(link.id))

    def switches_view(self) -> List[Dict[str, Any]]:
        """Your switches, in the order you added them: identity, state, system info and ports."""
        out = []
        with self.lock:
            for c in self.cfg.get("switches") or []:
                link = self.switches.get(c["id"])
                if link is None:
                    continue
                out.append({"id": c["id"], "label": self.switch_label(c["id"]), "name": c.get("name", ""),
                            "host": c.get("host", ""), "uplink": c.get("uplink") or {}, "sys": dict(link.sys),
                            "ports": list(link.ports), **{k: link.status.get(k, "") for k in ("state", "error", "kind")},
                            "table": link.topo.get("table")})
        return out

    def vlan_view(self) -> Dict[str, Any]:
        """The VLAN configuration of the router and of each RouterOS switch, as read (mcc/vlanconf.py snapshots)."""
        with self.lock:
            switches = [{"id": c["id"], "label": self.switch_label(c["id"]), "config": dict(link.vlan),
                         "error": link.vlan_error}
                        for c in self.cfg.get("switches") or []
                        for link in [self.switches.get(c["id"])] if link is not None]
            return {"router": dict(self.vlan_conf), "switches": switches}

    def cabling_view(self) -> Dict[str, Any]:
        """What is cabled to what, from the devices' own neighbor tables (mcc/cabling.py), plus the end devices that
        announced themselves. The router and RouterOS switches answer with a neighbor table; a SwOS switch can't."""
        view = self.vlan_view()
        devices: List[Dict[str, Any]] = []
        neighbors: Dict[str, List[Dict[str, Any]]] = {}
        learned: Dict[str, Dict[str, Set[str]]] = {}  # device -> port -> MACs it learnt there (not its own)

        def from_snapshot(key: str, name: str, role: str, host: str, snap: Dict[str, Any]) -> None:
            seen: Dict[str, Set[str]] = defaultdict(set)
            for h in snap.get("hosts", []):
                mac = cabling.norm_mac(h.get("mac-address"))
                if mac and not to_bool(h.get("local")) and not to_bool(h.get("disabled")) and h.get("on-interface"):
                    seen[h["on-interface"]].add(mac)
            learned[key] = seen
            ports = {i["name"]: {"comment": i.get("comment", ""), "speed": snap.get("rates", {}).get(i["name"], ""),
                                 "running": i.get("running") in (True, "true"), "mtu": to_int(i.get("actual-mtu") or i.get("mtu"))}
                     for i in snap.get("interfaces", []) if i.get("type") == "ether" and i.get("name")}
            macs = {r.get("mac-address") for r in snap.get("interfaces", []) + snap.get("bridges", []) if r.get("mac-address")}
            devices.append({"key": key, "name": name, "role": role, "host": host, "board": snap.get("board", ""),
                            "kind": "routeros", "macs": macs, "ports": ports})
            neighbors[key] = list(snap.get("neighbors") or [])

        with self.lock:
            router_name = self.router_info.get("identity") or "router"
        if view["router"]:
            from_snapshot("router", router_name, "router", self.router_host_ip, view["router"])
        for sw in view["switches"]:
            key, link = "sw:" + sw["id"], self.switches.get(sw["id"])
            host = topology._host_ip(self.switch_cfg(sw["id"]).get("host", ""))
            if sw["config"]:
                from_snapshot(key, sw["label"], "switch", host, sw["config"])
            elif link is not None and link.ports:  # SwOS: ports and MACs, but no neighbor protocol
                devices.append({"key": key, "name": sw["label"], "role": "switch", "host": host, "kind": "swos",
                                "board": link.sys.get("model", ""),
                                "macs": {m for m in [link.sys.get("mac", "")] + list(link.sys.get("macs") or []) if m},
                                "ports": {p["name"]: {"comment": p.get("comment", ""), "speed": p.get("speed", ""),
                                                      "running": bool(p.get("link")), "mtu": 0} for p in link.ports}})
        devices = vlans.tell_apart(devices)
        out = cabling.build(devices, neighbors)
        by_key = {d["key"]: d for d in devices}
        infra = {cabling.norm_mac(m) for d in devices for m in d["macs"]}
        for ep in out["endpoints"]:  # who made the NIC, when it says nothing else
            v = self.vendors.lookup(ep["mac"]) if ep["mac"] else {}
            ep["vendor"] = v.get("vendor", "") if isinstance(v, dict) else ""
        # What is behind each live port that isn't a cable between two devices MCC reads: the devices the switch learnt
        # there (printers, PCs, Wi-Fi clients behind an access point), or nothing heard at all.
        cabled = {(l[e]["dev"], l[e]["port"]) for l in out["links"] for e in ("a", "b")}
        ep_at = {(a["dev"], a["port"]): ep for ep in out["endpoints"] for a in ep["attached"]}
        out["ports"] = []
        for d in devices:
            if d["key"] not in learned:
                continue
            for port, info in sorted(d["ports"].items(), key=lambda kv: vlans.natural_key(kv[0])):
                if not info.get("running") or (d["key"], port) in cabled:
                    continue
                ep = ep_at.get((d["key"], port))
                macs = sorted(learned[d["key"]].get(port, set()) - infra - ({ep["mac"]} if ep and ep.get("mac") else set()))
                people = []
                for m in macs:
                    k = self.devices.get(m) or {}
                    v = self.vendors.lookup(m)
                    people.append({"mac": m, "ip": k.get("ip", ""), "name": k.get("name") or k.get("hostname") or "",
                                   "vendor": v.get("vendor", "") if isinstance(v, dict) else "", "random": bool(isinstance(v, dict) and v.get("random"))})
                out["ports"].append({"dev": d["key"], "port": port, "comment": info.get("comment", ""), "speed": info.get("speed", ""),
                                     "endpoint": ep["key"] if ep else None, "count": len(people), "devices": people[:40]})
        out["devices"] = [{"key": d["key"], "name": d["name"], "role": d["role"], "board": d.get("board", ""),
                           "host": d.get("host", ""), "kind": d["kind"],
                           "ports": [dict(name=p, **info) for p, info in sorted(d["ports"].items(), key=lambda kv: vlans.natural_key(kv[0]))]}
                          for d in devices]
        out["at"] = time.time()
        for l in out["links"]:
            for end in ("a", "b"):
                l[end]["name"] = by_key[l[end]["dev"]]["name"]
        return out

    def vlan_analysis(self) -> Dict[str, Any]:
        """Where each VLAN goes and what is misconfigured (mcc/vlans.py), over the router and the managed switches
        MCC could read. A switch without a VLAN API (SwOS) is unknown: a VLAN that reaches it is not called broken."""
        topo = self.topology_view()
        view = self.vlan_view()
        with self.lock:
            router_name = self.router_info.get("identity") or "router"
            router_host = self.router_info.get("host", "")
        devices: List[Dict[str, Any]] = [{
            "key": "router", "name": router_name, "role": "router", "host": router_host,
            "board": self.router_info.get("board", ""),
            "status": "ok" if view["router"] else "reading", "message": "" if view["router"] else "not read yet",
            "snapshot": view["router"] or None}]
        for sw in view["switches"]:
            cfg = self.switch_cfg(sw["id"])
            link = self.switches.get(sw["id"])
            kind = (link.status.get("kind") if link else "") or ""
            snap = sw["config"] or None
            status, message = "ok", ""
            if kind == "routeros" and snap is None:
                status, message = ("error", sw["error"]) if sw["error"] else ("reading", "not read yet")
            devices.append({"key": "sw:" + sw["id"], "name": sw["label"], "role": "switch",
                            "host": cfg.get("host", ""), "board": (link.sys.get("model") if link else "") or "",
                            "status": status, "message": message, "snapshot": snap})
        have = {d["key"] for d in devices}
        # the cables the devices name themselves (exact ports at both ends); where no neighbor table could be read, the
        # topology's guess from MAC tables
        links = [{"id": l["id"], "a": {"dev": l["a"]["dev"], "port": l["a"]["port"]}, "b": {"dev": l["b"]["dev"], "port": l["b"]["port"]}}
                 for l in self.cabling_view()["links"] if l["a"]["dev"] in have and l["b"]["dev"] in have]
        source = "neighbors"
        if not links:
            source = "mac-table"
            for n in sorted((n for n in topo["nodes"] if n.get("parent") and n["type"] == "switch" and n.get("managed")),
                            key=lambda n: n["id"]):
                if n["id"] in have and n["parent"] in have:
                    links.append({"id": "L{}".format(len(links) + 1), "a": {"dev": n["parent"], "port": n["port"]},
                                  "b": {"dev": n["id"], "port": n["local_port"]}})
        out = vlans.analyze(devices, links, self.cfg.get("vlan_expected") or [])
        out["links_from"] = source
        return out

    def set_vlan_expected(self, key: str, expected: bool) -> List[str]:
        """Mark a VLAN issue as intended (or not). Only a key the analysis currently produces can be marked, so the
        list can't fill up with junk; a key that no longer matches anything stays until it is cleared."""
        key = str(key or "").strip()
        current = list(self.cfg.get("vlan_expected") or [])
        if expected and key not in current:
            if key not in {i["key"] for i in self.vlan_analysis()["issues"]}:
                raise ValueError("that issue isn't in the current analysis")
            current.append(key)
        elif not expected and key in current:
            current.remove(key)
        else:
            return current
        self.cfg.update({"vlan_expected": current})
        return current

    def topology_view(self) -> Dict[str, Any]:
        """The network's shape, for the Topology page (mcc/topology.py)."""
        switches = self.switches_view()
        for sw in switches:
            sw["topo"] = self.switches[sw["id"]].topo
        with self.lock:
            ifaces = [dict(i, wan=i["name"] in self.wan_ifaces()) for i in self.ifaces.values()]
            devices = [dict(d) for d in self.devices.values()]
            neighbors = list(self.neighbors)
            info = dict(self.router_info)
        rates = {h["ip"]: (h.get("up", 0.0), h.get("down", 0.0)) for h in self.last_hosts}
        out = topology.build(info, ifaces, devices, neighbors, switches, rates, self.vpn_ifaces(), self._segment_of)
        out["at"] = time.time()
        return out

    # ------------------------------------------------------------------------------------------
    # snapshots
    # ------------------------------------------------------------------------------------------
    def _threat_changed(self, t: Dict[str, Any]) -> None:
        # its own lock: this runs inside the detector's lock, and snapshot() takes hub -> detector
        with self._dirty_lock:
            self._threat_dirty[t["id"]] = t

    def _tick_loop(self) -> None:
        while not self._stop.is_set():
            t0 = time.time()
            try:
                self.detector.tick(t0)
                snap = self.snapshot(t0)
                self.detector.on_hosts(snap["traffic"]["hosts"], t0)
                self.lan_hist.append((t0, snap["lan"]["to_clients_bps"], snap["lan"]["to_servers_bps"]))
                self.last_hosts = snap["traffic"]["hosts"]
                with self.lock:
                    logs, self._log_pending = self._log_pending, []
                with self._dirty_lock:
                    dirty, self._threat_dirty = self._threat_dirty, {}
                if dirty:
                    with self.detector.lock:  # a stable copy: the detector keeps updating the originals
                        changed = [copy.deepcopy(t) for t in dirty.values()]
                    for t in changed:
                        self.publish("threat", t)
                if logs:
                    self.publish("logs", logs[-300:])
                self.publish("tick", snap)
            except Exception as e:
                self.router_status["tasks"]["tick"] = "{}: {}".format(type(e).__name__, e)
            took = time.time() - t0
            self.tick_ms = self.tick_ms * 0.8 + took * 1000 * 0.2
            self._stop.wait(max(0.1, 1.0 - took))

    def flow_rate(self, now: float) -> float:
        recent = [n for t, n in self._flow_rate if now - t <= 60]
        return sum(recent) / 60.0

    def status(self) -> Dict[str, Any]:
        now = time.time()
        r = dict(self.router_status)
        r["tasks"] = {k: v for k, v in r.get("tasks", {}).items() if v}
        r["host"] = self.cfg.get("router.host")
        r["stale"] = bool(self.ros) and now - r.get("last_ok", 0) > 15
        q = dict(self.qbtlink.status)
        q["host"] = self.cfg.get("qbt.host")
        q["stale"] = q["state"] == "ok" and now - q.get("last_ok", 0) > 15
        q["count"] = self.qbtlink.total
        pl = dict(self.plexlink.status)
        pl["host"] = self.cfg.get("plex.host")
        pl["stale"] = pl["state"] == "ok" and now - pl.get("last_ok", 0) > 30
        pl["streams"] = len(self.plexlink.sessions)
        pl["has_token"] = bool(self.plexlink.client and self.plexlink.client.token)
        return {
            "router": r,
            "qbt": q,
            "plex": pl,
            "switch": self._switch_summary(),
            "switches": [{"id": sid, "label": self.switch_label(sid), "host": self.switch_cfg(sid).get("host", ""),
                          **{k: link.status.get(k, "") for k in ("state", "error", "kind")}}
                         for sid, link in list(self.switches.items())],
            "flows": dict(self.flow_col.status(), records=self.flow_records, rate=self.flow_rate(now),
                          live=now - self.flow_col.last_at < 120, templates_waiting=self.flow_parser.waiting),
            "syslog": dict(self.syslog_col.status(), live=now - self.syslog_at < 120),
            "traffic_source": self.traffic.source(now),
            "mcc_ip": self.mcc_ip() if self.ros else "",
            # how hard the server is working: a tick near 1000 ms means this machine can't keep up
            "server": {"tick_ms": round(self.tick_ms, 1), "clients": len(self.bus.clients),
                       "ticks_skipped": self.bus.ticks_skipped, "resyncs": self.bus.resyncs},
        }

    def _switch_summary(self) -> Dict[str, Any]:
        """All your switches in one status chip: ok when every connected one answers."""
        links = list(self.switches.values())
        on = [x for x in links if x.status["state"] != "off"]
        bad = [x for x in on if x.status["state"] == "error"]
        return {"state": "off" if not on else "error" if bad else "ok", "count": len(links), "connected": len(on),
                "ok": len(on) - len(bad), "error": "; ".join("{}: {}".format(self.switch_label(x.id), x.status["error"])
                                                             for x in bad),
                "kind": on[0].status.get("kind", "") if len(on) == 1 else ""}

    def snapshot(self, now: Optional[float] = None) -> Dict[str, Any]:
        now = now or time.time()
        pins = {ip: self.is_lan(ip) for ip in self.pinned()}
        with self.lock:
            traffic = self.traffic.snapshot(now, self.blocked, self.detector.subject_threats(), limit_pairs=80,
                                            pinned=pins, vpn=self.vpn_ifaces(),
                                            vpn_required=self.cfg.get("vpn.required") or [])
            ifaces = sorted(self.ifaces.values(), key=lambda i: (not i["wan"], i["name"]))
            wan = [i for i in ifaces if i["wan"]]
            info = dict(self.router_info)
        switches = self.switches_view()
        threats = self.detector.list()
        open_t = [t for t in threats if t["status"] == "open"]
        return {
            "t": now,
            "level": self.detector.level(now),
            "status": self.status(),
            "router": info,
            "ifaces": ifaces,
            "wan": {"rx_bps": sum(i["rx_bps"] for i in wan), "tx_bps": sum(i["tx_bps"] for i in wan),
                    "names": [i["name"] for i in wan],
                    "down_mbps": self.cfg.get("wan.down_mbps"), "up_mbps": self.cfg.get("wan.up_mbps")},
            "switches": switches,
            "traffic": traffic,
            "vpn": self.vpn_status(now),
            "torrents": self.qbt_view(),
            "plex": {"sessions": self.plex_view(), "connections": self.plex_connections(traffic["source"], now),
                     "net": self.plexnet_status(), "events": self.plex_events.list(20)},
            "lan": self._lan_view(traffic, ifaces, switches),
            "geo": self._geo_view(traffic),
            "counts": {"threats_open": len(open_t),
                       "threats_new": len([t for t in open_t if now - t.get("first_ts", 0) < 300]),
                       "actions_pending": len([a for a in self.actions.items.values() if a["status"] == "pending"]),
                       "advisor_open": self.advisor.counts()["open"], "advisor_high": self.advisor.counts()["high"],
                       "blocked": len(self.blocked), "devices": len(self.devices), "log_seq": self.log_seq},
        }

    def _lan_view(self, traffic: Dict[str, Any], ifaces: List[Dict[str, Any]],
                  switches: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Device-to-device traffic, what the router can see of it, and each LAN port's activity: how much of a
        port's traffic MCC can put a conversation to. The rest was switched where the router can't see it."""
        lan = traffic.pop("lan")
        with self.lock:
            devs = list(self.devices.values())
            bports = dict(self.bridge_ports)
            fw = self.bridge_fw
            nets = list(self.router_nets)
        wan, vpn = self.wan_ifaces(), self.vpn_ifaces()
        port_of = {d["ip"]: d.get("port") or "" for d in devs if d.get("ip")}
        behind: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for d in devs:
            if d.get("port"):
                behind[d["port"]].append({"ip": d.get("ip", ""), "name": d.get("name") or d.get("hostname") or "",
                                          "mac": d.get("mac", ""),
                                          "label": (d.get("identity") or {}).get("label", ""),
                                          "kind": (d.get("identity") or {}).get("kind", "")})
        seen: Dict[str, float] = defaultdict(float)
        for h in traffic["hosts"]:  # Internet traffic crosses the device's port
            if port_of.get(h["ip"]):
                seen[port_of[h["ip"]]] += h["up"] + h["down"]
        for c in lan["pairs"]:  # a conversation between two ports crosses both
            a, b = port_of.get(c["client"], ""), port_of.get(c["server"], "")
            if a != b:
                for port in (a, b):
                    if port:
                        seen[port] += c["up"] + c["down"]
        ports = []
        for i in ifaces:
            name = i["name"]
            if name in wan or name in vpn or not (name in bports or name in behind):
                continue
            rate = i["rx_bps"] + i["tx_bps"]
            ports.append({"name": name, "comment": i.get("comment", ""), "running": i["running"], "rx_bps": i["rx_bps"],
                          "tx_bps": i["tx_bps"], "hw": (bports.get(name) or {}).get("hw"),
                          "bridge": (bports.get(name) or {}).get("bridge", ""),
                          "devices": sorted(behind.get(name, []), key=lambda d: d["ip"])[:16],
                          "device_count": len(behind.get(name, [])), "seen_bps": min(seen.get(name, 0.0), rate),
                          "seen_pct": round(100 * min(seen.get(name, 0.0), rate) / rate) if rate >= 50e3 else None})
        ports.sort(key=lambda x: -(x["rx_bps"] + x["tx_bps"]))
        ident = {d["ip"]: d.get("identity") or {} for d in devs if d.get("ip")}
        for d in lan["devices"]:  # what each one is (mcc/identify.py)
            i = ident.get(d["ip"], {})
            d["kind"], d["guess"] = i.get("kind", ""), i.get("label", "") if i.get("confidence") not in (None, "none") else ""
        segments = sorted({(iface, str(net)) for iface, net in nets
                           if net.version == 4 and iface not in wan and iface not in vpn and net.prefixlen < 31})
        lan["visibility"] = {"bridge_firewall": fw, "offloaded": sorted(n for n, b in bports.items() if b["hw"]),
                             "via_cpu": sorted(n for n, b in bports.items() if not b["hw"]),
                             "segments": [{"iface": a, "net": n} for a, n in segments]}
        lan["ports"] = ports
        lan["switches"] = [{"id": sw["id"], "label": sw["label"], "ports": [
            {"n": p["n"], "name": p.get("name") or str(p["n"]), "link": p.get("link"), "rx_bps": p.get("rx_bps"),
             "tx_bps": p.get("tx_bps")} for p in sw["ports"] if p.get("link")]} for sw in switches]
        return lan

    def public_addrs(self) -> List[str]:
        return sorted(a for a in self.router_addrs if ip_obj(a) is not None and not is_local_scope(a))

    def _geo_view(self, traffic: Dict[str, Any]) -> Dict[str, Any]:
        """Locate the Internet peers (in place) and roll them up by country."""
        countries: Dict[str, Dict[str, Any]] = {}
        located = 0
        for p in traffic["peers"]:
            g = self.geo.locate(p["ip"])
            p["geo"] = g
            if not g:
                continue
            located += 1
            c = countries.setdefault(g["cc"] or "?", {"cc": g["cc"], "country": g["country"], "up": 0.0, "down": 0.0,
                                                      "peers": 0, "threat": ""})
            c["up"] += p["up"]
            c["down"] += p["down"]
            c["peers"] += 1
            if p.get("threat"):
                c["threat"] = p["threat"]
        return {"home": self.geo.home(self.public_addrs()), "source": "database" if self.geo.db else
                "demo" if self.geo.demo else "none", "dbip": bool(self.geo.db and "dbip" in self.geo.db.path.name.lower()),
                "located": located, "peers": len(traffic["peers"]),
                "countries": sorted(countries.values(), key=lambda c: -(c["up"] + c["down"]))[:20]}

    def full_state(self) -> Dict[str, Any]:
        now = time.time()
        snap = self.snapshot(now)
        with self.lock:
            hist = {n: [[round(t, 1), round(rx), round(tx)] for t, rx, tx in h] for n, h in self.iface_hist.items()}
            health = [[round(t, 1), round(c, 1), round(m, 1)] for t, c, m in self.health_hist]
            lan = [[round(t, 1), round(d), round(u)] for t, d, u in self.lan_hist]
            sw = {sid: {str(n): [[round(t, 1), round(rx), round(tx)] for t, rx, tx in h] for n, h in link.hist.items()}
                  for sid, link in self.switches.items()}
            logs = list(self.logs)[-500:]
        return {"snapshot": snap, "history": {"ifaces": hist, "health": health, "switch": sw, "lan": lan},
                "threats": self.detector.list(), "actions": self.actions.list(), "logs": logs,
                "entries": self.entries, "config": self.cfg.public(), "rules": RULES,
                "ignore": self.detector.suppressions_list(), "categories": CATEGORIES, "kinds": KINDS, "pins": self.pins_list()}

    def devices_view(self) -> List[Dict[str, Any]]:
        known = self.detector.known_devices()
        pins = self.pinned()
        snap_hosts = {h["ip"]: h for h in self.traffic.snapshot(time.time())["hosts"]}
        out = []
        with self.lock:
            for mac, d in self.devices.items():
                k = known.get(mac, {})
                h = snap_hosts.get(d.get("ip", ""), {})
                out.append(dict(d, known=bool(k.get("known", True)), first_seen=k.get("first_seen", ""),
                                pinned=d.get("ip", "") in pins,
                                up=h.get("up", 0.0), down=h.get("down", 0.0), conns=h.get("conns", 0),
                                threat=self.detector.subject_threats().get(d.get("ip", ""), ""),
                                quarantined=any(e["ip"] == d.get("ip") and e["list"] == QUARANTINE_LIST
                                                for e in self.entries)))
        out.sort(key=lambda d: (not d["pinned"], d["known"], [int(x) if x.isdigit() else 0 for x in d.get("ip", "").split(".")]))
        return out

    def host_view(self, ip: str) -> Dict[str, Any]:
        det = self.traffic.host_detail(ip)
        for p in det["pairs"]:  # where each path goes (the drawer and the globe single it out)
            other = p["remote"] if p["local"] == ip else p["local"]
            p["other_geo"] = None if self.is_lan(other) else self.geo.locate(other)
        dev = next((d for d in self.devices.values() if d.get("ip") == ip), None)
        threats = [t for t in self.detector.list() if t.get("subject") == ip or t.get("target") == ip]
        actions = [a for a in self.actions.list() if a["params"].get("ip") == ip]
        entries = [e for e in self.entries if e["ip"] == ip]
        return {"ip": ip, "name": self.name_of(ip), "lan": self.is_lan(ip), "device": dev, "threats": threats[:20],
                "actions": actions[:20], "entries": entries, "protected": self.protected_ips().get(ip, ""),
                "blocklisted": self.detector.blocklist.contains(ip), "geo": self.geo.locate(ip),
                "pinned": ip in self.pinned(), **det}


def _flow_conn(g: Dict[str, Any]) -> Dict[str, Any]:
    """A flow record in the connection table's shape (for device fingerprints): the port is the responder's."""
    if g["dir"] == "lan":
        client, server, port, _ = lan_flow_ends(g)
        return {"local": client, "remote": server, "dir": "lan", "proto": g.get("proto_name", ""), "port": port}
    initiator_side = g["src"] == g["local"]
    if g["dir"] == "out":
        port = g["dport"] if initiator_side else g["sport"]
    else:
        port = g["sport"] if initiator_side else g["dport"]
    return {"local": g["local"], "remote": g["remote"], "dir": g["dir"], "proto": g.get("proto_name", ""), "port": port}
