"""Test suite (stdlib only). Runs against the simulated router/switch in mcc/sim.py.

    python tests/run_tests.py            everything
    python tests/run_tests.py detect     tests whose name contains 'detect'
"""

from __future__ import annotations

import http.client
import ipaddress
import os
import json
import secrets
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from mcc import sim  # noqa: E402
from mcc.actions import ActionEngine, ActionError  # noqa: E402
from mcc.collectors import FlowParser, UdpCollector, classify, split_syslog  # noqa: E402
from mcc.config import Config  # noqa: E402
from mcc.detect import Blocklist, Detector  # noqa: E402
from mcc import hub as hub_mod  # noqa: E402
from mcc.hub import Hub  # noqa: E402
from mcc.identify import Fingerprints, apply_override, brand_of, identify  # noqa: E402
from mcc.oui import MacVendors, build as oui_build, is_random, short_name  # noqa: E402
from mcc.routeros import RouterOS, RouterOSError, cli_line  # noqa: E402
from mcc.server import make_server  # noqa: E402
from mcc.swos import SwOS, SwOSError, hexstr, parse_js  # noqa: E402
from mcc.classify import classify_lan  # noqa: E402
from mcc.traffic import TrafficModel, lan_flow_ends, parse_rate  # noqa: E402
from mcc.util import is_local_scope, parse_duration, split_hostport  # noqa: E402

TESTS = []


def test(fn):
    TESTS.append(fn)
    return fn


def eq(a, b, msg=""):
    if a != b:
        raise AssertionError("{}: expected {!r}, got {!r}".format(msg or "mismatch", b, a))


def ok(cond, msg):
    if not cond:
        raise AssertionError(msg)


def wait_for(fn, timeout=10.0, step=0.1):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return fn()


class Env:
    """A temp data dir + simulated network + hub, torn down afterwards."""

    def __init__(self, script=False, speed=1.0, connect=True, blocklist="192.0.2.66\n"):
        self.dir = Path(tempfile.mkdtemp(prefix="mcc-test-"))
        (self.dir / "blocklist.txt").write_text(blocklist, encoding="utf-8")
        self.world = sim.World(seed=3, speed=speed, script=script).start()
        self.router = sim.serve(sim.make_router(self.world))
        self.switch = sim.serve(sim.make_swos(self.world))  # the CRS309
        self.switch2 = sim.serve(sim.make_swos(self.world, sid="css610"))  # the office CSS610 behind it
        self.cfg = Config(self.dir)
        self.cfg.update({"collectors": {"bind": "127.0.0.1", "flow_port": 0, "syslog_port": 0},
                         "blocklist_file": str(self.dir / "blocklist.txt"), "lan_networks": ["192.168.88.0/24"]})
        self.hub = Hub(self.cfg, self.dir)
        self.hub.start()
        if connect:
            self.hub.connect_router("127.0.0.1", "admin", "demo", scheme="http", port=self.router.server_address[1])
            wait_for(lambda: self.hub.router_addrs, 5)

    def ros(self):
        return RouterOS("127.0.0.1", "admin", "demo", "http", self.router.server_address[1])

    def close(self):
        self.hub.stop()
        self.world.stop()
        self.router.shutdown()
        self.switch.shutdown()
        self.switch2.shutdown()
        shutil.rmtree(self.dir, ignore_errors=True)

    def connect_switches(self):
        a = self.hub.connect_switch("127.0.0.1:{}".format(self.switch.server_address[1]), "admin", "")
        b = self.hub.connect_switch("127.0.0.1:{}".format(self.switch2.server_address[1]), "admin", "", name="office")
        return a["id"], b["id"]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


# ============================================================================================
# parsing
# ============================================================================================
@test
def t_util_parsing():
    eq(parse_duration("1w2d3h4m5s"), 604800 + 2 * 86400 + 3 * 3600 + 4 * 60 + 5, "duration")
    eq(parse_duration("00:01:30"), 90, "clock duration")
    eq(split_hostport("1.2.3.4:443"), ("1.2.3.4", 443), "v4 hostport")
    eq(split_hostport("[2001:db8::1]:53"), ("2001:db8::1", 53), "v6 hostport")
    eq(split_hostport("2001:db8::1"), ("2001:db8::1", None), "bare v6")
    ok(is_local_scope("192.168.1.5") and is_local_scope("fd00::1"), "RFC1918/ULA are local")
    ok(not is_local_scope("203.0.113.9") and not is_local_scope("198.51.100.2"),
       "documentation ranges are NOT local (ipaddress.is_private says they are)")
    eq(parse_rate("12.5kbps"), 12500.0, "rate with unit")
    eq(parse_rate("3000"), 3000.0, "plain rate")


@test
def t_cli_rendering():
    eq(cli_line("PUT", "/ip/firewall/address-list", {"list": "mcc-blocked", "address": "1.2.3.4", "comment": "mcc: x y"}),
       '/ip firewall address-list add list=mcc-blocked address=1.2.3.4 comment="mcc: x y"', "add")
    eq(cli_line("PATCH", "/interface/*3", {"disabled": "true"}, "ether3"), "/interface set ether3 disabled=yes", "set")
    eq(cli_line("DELETE", "/ip/firewall/raw/*A"), "/ip firewall raw remove [find .id=*A]", "remove")
    eq(cli_line("POST", "/ip/traffic-flow/set", {"enabled": "yes"}), "/ip traffic-flow set enabled=yes", "singleton set")


@test
def t_swos_parse():
    d = parse_js("{en:0x3ff,lnk:0x5,nm:['506f727431','7366702b31'],spd:[0x02,0x03],x:[1,-2,3.5],s:\"q\"}")
    eq(d["en"], 0x3FF, "hex int")
    eq([hexstr(n) for n in d["nm"]], ["Port1", "sfp+1"], "hex names")
    eq(d["x"], [1, -2, 3.5], "numbers")
    try:
        parse_js("{en:0x3ff,")
        raise AssertionError("truncated data should fail")
    except SwOSError:
        pass


@test
def t_swos_reader_digest():
    w = sim.World(script=False)
    srv = sim.serve(sim.make_swos(w, password="pw"))
    try:
        host = "127.0.0.1:{}".format(srv.server_address[1])
        data = SwOS(host, "admin", "pw").read()
        eq(len(data["ports"]), 9, "port count")
        eq(data["ports"][1]["name"], "sfp1", "decoded name")
        eq(data["ports"][1]["speed"], "10G", "speed code")
        eq(data["sys"]["model"], "CRS309-1G-8S+", "model")
        ok(data["ports"][6]["link"] is False, "sfp6 has no link")
        try:
            SwOS(host, "admin", "wrong").read()
            raise AssertionError("bad password accepted")
        except SwOSError as e:
            ok("refused" in str(e), "clear auth error: {}".format(e))
    finally:
        srv.shutdown()


def _v5(flows):
    hdr = struct.pack("!HHIIIIBBH", 5, len(flows), 1000, int(time.time()), 0, 1, 0, 0, 0)
    body = b""
    for src, dst, sport, dport, proto, flags, nbytes, pkts in flows:
        body += struct.pack("!4s4s4sHHIIIIHHBBBBHHBBH", ipaddress.IPv4Address(src).packed,
                            ipaddress.IPv4Address(dst).packed, b"\0" * 4, 1, 2, pkts, nbytes, 100, 900,
                            sport, dport, 0, flags, proto, 0, 0, 0, 24, 24, 0)
    return hdr + body


@test
def t_flow_parsing():
    p = FlowParser()
    f = p.parse(_v5([("192.168.1.2", "8.8.8.8", 5555, 53, 17, 0, 120, 1)]), "r")
    eq((f[0]["src"], f[0]["dport"], f[0]["proto"], f[0]["bytes"]), ("192.168.1.2", 53, 17, 120), "v5 record")
    eq(round(f[0]["duration"], 1), 0.8, "v5 duration")
    # IPFIX exactly as the simulator (and RouterOS) sends it: template in the first packet only
    w = sim.World(script=False)
    pkt1 = w.ipfix([{"src": "203.0.113.5", "dst": "198.51.100.2", "sport": 4444, "dport": 22, "proto": 6,
                     "flags": 2, "bytes": 44, "packets": 1}], time.time())
    pkt2 = w.ipfix([{"src": "192.168.88.10", "dst": "52.216.8.1", "sport": 50000, "dport": 443, "proto": 6,
                     "flags": 0x1A, "bytes": 10 ** 9, "packets": 700000}], time.time())
    p2 = FlowParser()
    a = p2.parse(pkt1, "r")
    b = p2.parse(pkt2, "r")
    eq((a[0]["src"], a[0]["dport"], a[0]["flags"]), ("203.0.113.5", 22, 2), "ipfix record via template")
    eq(b[0]["bytes"], 10 ** 9, "64-bit counters")
    # data before its template is counted, not crashed on
    p3 = FlowParser()
    eq(p3.parse(pkt2, "r"), [], "no template yet")
    eq(p3.waiting, 1, "waiting counter")
    # NetFlow v9
    tmpl = struct.pack("!HH", 300, 4) + struct.pack("!HHHHHHHH", 8, 4, 12, 4, 11, 2, 1, 4)
    data = ipaddress.IPv4Address("10.0.0.1").packed + ipaddress.IPv4Address("1.1.1.1").packed + struct.pack("!HI", 443, 999)
    v9 = struct.pack("!HHIIII", 9, 2, 0, 0, 1, 7) + struct.pack("!HH", 0, 4 + len(tmpl)) + tmpl + \
        struct.pack("!HH", 300, 4 + len(data)) + data
    r = FlowParser().parse(v9, "r")
    eq((r[0]["src"], r[0]["dst"], r[0]["dport"], r[0]["bytes"]), ("10.0.0.1", "1.1.1.1", 443, 999), "v9")
    for bad in (b"\x00", b"\x00\x07" + b"\x00" * 30):
        try:
            FlowParser().parse(bad, "r")
            raise AssertionError("malformed packet accepted")
        except ValueError:
            pass


@test
def t_syslog_parsing():
    t, m = split_syslog(b"<134>firewall,info MCC-IN input: in:ether1 out:(unknown 0), connection-state:new src-mac "
                        b"64:d1:54:aa:bb:cc, proto TCP (SYN), 203.0.113.9:51515->198.51.100.2:22, len 60")
    eq(t, "firewall,info", "topics")
    c = classify(t, m)
    eq((c["kind"], c["prefix"], c["chain"], c["src"], c["dport"], c["flags"]),
       ("fw", "MCC-IN", "input", "203.0.113.9", 22, "SYN"), "firewall line")
    t, m = split_syslog(b"<30>Oct  5 12:00:00 MikroTik system,error,critical login failure for user admin from "
                        b"203.0.113.7 via winbox")
    eq(t, "system,error,critical", "BSD format with hostname")
    c = classify(t, m)
    eq((c["kind"], c["user"], c["src"], c["via"]), ("login_fail", "admin", "203.0.113.7", "winbox"), "login failure")
    eq(classify("interface,info", "ether3 link down")["kind"], "link", "link")
    icmp = classify("firewall,info", "input: in:ether1 out:(unknown 0), proto ICMP (type 8, code 0), 1.2.3.4->5.6.7.8, len 84")
    eq((icmp["src"], icmp["dport"]), ("1.2.3.4", 0), "ICMP has no ports")


# ============================================================================================
# traffic + detection
# ============================================================================================
def _model():
    return TrafficModel(lambda: [ipaddress.ip_network("192.168.88.0/24")], lambda: {"198.51.100.2", "192.168.88.1"},
                        lambda ip: "")


@test
def t_traffic_orientation():
    m = _model()
    rows = m.ingest_conns([
        {".id": "*1", "src-address": "192.168.88.10:5000", "dst-address": "52.216.8.1:443",
         "reply-src-address": "52.216.8.1:443", "protocol": "tcp", "orig-rate": "8000000", "repl-rate": "1000"},
        {".id": "*2", "src-address": "203.0.113.5:40000", "dst-address": "198.51.100.2:22",
         "reply-src-address": "192.168.88.70:22", "protocol": "tcp", "orig-rate": "2000", "repl-rate": "500000"},
    ])
    eq((rows[0]["local"], rows[0]["dir"], rows[0]["up"]), ("192.168.88.10", "out", 8e6), "outbound: orig = upload")
    eq((rows[1]["local"], rows[1]["remote"], rows[1]["dir"]), ("192.168.88.70", "203.0.113.5", "in"),
       "dst-nat'ed inbound maps to the internal server")
    eq(rows[1]["up"], 500000.0, "inbound: reply = upload")
    snap = m.snapshot()
    eq(snap["source"], "conntrack", "live source")
    eq(round(snap["out_bps"]), 8500000, "total upload")
    # counters without rate fields -> deltas between polls
    m2 = _model()
    base = {".id": "*9", "src-address": "192.168.88.5:1", "dst-address": "1.1.1.1:443", "protocol": "tcp"}
    m2.ingest_conns([dict(base, **{"orig-bytes": "0", "repl-bytes": "0"})], now=100.0)
    r = m2.ingest_conns([dict(base, **{"orig-bytes": "1000", "repl-bytes": "5000"})], now=102.0)
    eq((r[0]["up"], r[0]["down"]), (4000.0, 20000.0), "delta rates")


@test
def t_traffic_types():
    from mcc import classify
    cases = [
        (("TCP", 443, "rr3---sn-ab5l6n7s.googlevideo.com"), "streaming"),
        (("TCP", 443, "ipv4-c001-dfw001.1.oca.nflxvideo.net"), "streaming"),
        (("UDP", 51413, ""), "p2p"), (("TCP", 6881, ""), "p2p"),
        (("UDP", 8801, ""), "calls"), (("TCP", 443, "zoom.us"), "calls"),
        (("TCP", 443, "steamcontent.com"), "gaming"), (("UDP", 3074, ""), "gaming"),
        (("TCP", 443, "scontent.cdninstagram.com"), "social"), (("TCP", 6667, "irc.libera.chat"), "social"),
        (("TCP", 443, "bucket.s3.us-east-1.amazonaws.com"), "cloud"), (("TCP", 443, "p01-content.icloud-content.com"), "cloud"),
        (("TCP", 443, "tlu.dl.delivery.mp.microsoft.com"), "updates"), (("TCP", 443, "a1.tuyaus.com"), "iot"),
        (("UDP", 51820, ""), "remote"), (("ESP", 0, ""), "remote"), (("TCP", 993, ""), "mail"),
        (("UDP", 53, ""), "infra"), (("ICMP", 0, ""), "infra"),
        (("TCP", 443, ""), "web"), (("UDP", 443, ""), "web"), (("TCP", 12345, ""), "other"),
        # lookalikes don't count: a name must BE the domain or a subdomain of it
        (("TCP", 443, "netflix.com.evil.example"), "web"), (("TCP", 443, "spring.com"), "web"),
        (("TCP", 443, "notnetflix.com"), "web"),
        # names, a CNAME chain (first name that matches wins) and the wider port table
        (("TCP", 443, ["www.netflix.com", "d1.cloudfront.net"]), "streaming"),
        (("TCP", 443, ["d1.cloudfront.net"]), "web"),
        (("UDP", 123, "0.pool.ntp.org"), "infra"), (("TCP", 443, "imap.gmail.com"), "mail"),
        (("TCP", 443, "tracker.opentrackr.org"), "p2p"), (("TCP", 443, "api.petlibro.com"), "iot"),
        (("TCP", 443, "github.com"), "updates"), (("UDP", 16400, ""), "calls"), (("TCP", 1935, ""), "streaming"),
        (("TCP", 21, ""), "cloud"), (("TCP", 5228, ""), "social"), (("UDP", 9999, ""), "iot"),
        (("IGMP", 0, ""), "infra"), (("UDP", 3478, ""), "calls"),
    ]
    for args, want in cases:
        eq(classify.classify(*args)[0], want, "{} ->".format(args))
    ids = [c["id"] for c in classify.CATEGORIES]
    eq(len(ids), len(set(ids)), "category ids unique")
    # the P2P pattern: one host, many unnamed peers on random high ports
    pairs = [{"local": "192.168.1.5", "remote": "77.1.1.{}".format(i), "proto": "UDP", "port": 20000 + i, "dir": "out"}
             for i in range(8)]
    pairs.append({"local": "192.168.1.6", "remote": "88.1.1.1", "proto": "TCP", "port": 40000, "dir": "out"})
    classify.apply(pairs, lambda ip: "")
    ok(all(p["cat"] == "p2p" for p in pairs[:8]), "a swarm of unnamed high-port peers is P2P")
    eq(pairs[8]["cat"], "other", "a single unknown high-port connection is not")
    ok("P2P pattern" in pairs[0]["cat_why"], "and says why")
    m = _model()
    m.ingest_conns([
        {".id": "*1", "src-address": "192.168.88.30:5000", "dst-address": "45.57.40.1:443",
         "reply-src-address": "45.57.40.1:443", "protocol": "tcp", "orig-rate": "200000", "repl-rate": "16000000"},
        {".id": "*2", "src-address": "192.168.88.30:5001", "dst-address": "8.8.8.8:53",
         "reply-src-address": "8.8.8.8:53", "protocol": "udp", "orig-rate": "800", "repl-rate": "900"},
    ])
    m.name_of = lambda ip: {"45.57.40.1": "ipv4-c001.oca.nflxvideo.net"}.get(ip, "")
    snap = m.snapshot()
    eq(snap["types"][0]["id"], "streaming", "biggest type first")
    eq(snap["hosts"][0]["cat"], "streaming", "a host's dominant type")
    ok(set(snap["hosts"][0]["cats"]) == {"streaming", "infra"}, "a host's mix")
    eq({p["cat"] for p in snap["pairs"]}, {"streaming", "infra"}, "pairs labelled")


def _detector(tmp, **detect):
    cfg = Config(tmp)
    cfg.update({"detect": detect} if detect else {})
    (Path(tmp) / "bl.txt").write_text("192.0.2.66\n198.18.0.0/15\n", encoding="utf-8")
    events = []
    lan = ipaddress.ip_network("192.168.88.0/24")
    d = Detector(cfg, lambda ip: ipaddress.ip_address(ip) in lan, Path(tmp), events.append, Blocklist(Path(tmp) / "bl.txt"))
    return d, events


@test
def t_detect_scan_and_logins():
    tmp = tempfile.mkdtemp()
    try:
        d, _ = _detector(tmp)
        now = 1000.0
        for port in range(14):
            d.on_fw({"src": "203.0.113.9", "dst": "198.51.100.2", "dport": 1000 + port, "proto": "TCP"}, now + port)
        ok(not d.list(), "14 ports is below the threshold")
        d.on_fw({"src": "203.0.113.9", "dst": "198.51.100.2", "dport": 2000, "proto": "TCP"}, now + 15)
        t = d.list()[0]
        eq((t["rule"], t["subject"], t["role"]), ("scan", "203.0.113.9", "attacker"), "scan raised")
        eq(t["proposals"][0]["kind"], "block_ip", "suggests a block")
        for port in range(30):
            d.on_fw({"src": "203.0.113.9", "dst": "198.51.100.2", "dport": 3000 + port, "proto": "TCP"}, now + 16)
        eq(len([x for x in d.list() if x["rule"] == "scan"]), 1, "one threat per attacker, not one per packet")
        eq(d.list()[0]["severity"], "high", "escalates with volume")
        for i in range(5):
            d.on_login("203.0.113.77", "admin", "winbox", False, now + i)
        lg = next(x for x in d.list() if x["rule"] == "login")
        eq((lg["severity"], lg["role"]), ("critical", "attacker"), "external login guessing is critical")
        for i in range(5):
            d.on_login("192.168.88.40", "admin", "ssh", False, now + i)
        lan = next(x for x in d.list() if x["rule"] == "login" and x["subject"] == "192.168.88.40")
        eq((lan["severity"], lan["proposals"][0]["kind"]), ("high", "quarantine_host"), "a LAN host is quarantined, not blocked")
        eq(d.level(now + 10), "critical", "overall level")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_detect_outbound_rules():
    tmp = tempfile.mkdtemp()
    try:
        d, _ = _detector(tmp, fanout_peers=20, worm_dsts=10)
        now = 1000.0
        base = {"local": "192.168.88.50", "dir": "out", "proto_name": "TCP", "flags": 0x1A, "bytes": 100,
                "packets": 2, "duration": 1.0, "src": "192.168.88.50"}
        for i in range(10):
            d.on_flow(dict(base, dst="45.{}.1.1".format(i), remote="45.{}.1.1".format(i), sport=40000 + i, dport=23), now)
        rules = {t["rule"] for t in d.list()}
        ok("worm" in rules, "10 telnet destinations -> worm: {}".format(rules))
        ok("watchport" in rules, "telnet is a watched port")
        for i in range(20):
            d.on_flow(dict(base, dst="46.{}.1.1".format(i), remote="46.{}.1.1".format(i), sport=41000 + i, dport=443), now)
        ok(any(t["rule"] == "fanout" for t in d.list()), "fan-out")
        d.on_flow(dict(base, src="192.168.88.20", local="192.168.88.20", dst="192.0.2.66", remote="192.0.2.66",
                       sport=50000, dport=443), now)
        bl = next(t for t in d.list() if t["rule"] == "blocklist")
        eq((bl["severity"], bl["subject"]), ("critical", "192.168.88.20"), "blocklisted destination")
        eq([p["kind"] for p in bl["proposals"]], ["block_ip", "quarantine_host", "kill_connections"], "three suggestions")
        # reply traffic from a server isn't a scan of our ephemeral ports
        for i in range(40):
            d.on_flow({"src": "142.250.1.1", "dst": "192.168.88.30", "local": "192.168.88.30", "remote": "142.250.1.1",
                       "dir": "in", "proto_name": "TCP", "flags": 0x18, "sport": 443, "dport": 50000 + i,
                       "bytes": 9000, "packets": 9, "duration": 2.0}, now)
        ok(not any(t["rule"] == "scan" for t in d.list()), "replies don't look like a scan")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_detect_vpn_leak():
    from mcc.collectors import classify as classify_log, split_syslog
    tmp = tempfile.mkdtemp()
    try:
        d, _ = _detector(tmp)
        # what RouterOS logs for: /ip firewall filter set [find comment="Kill-switch: .42 must never use Bell"]
        #                         log=yes log-prefix=VPN-LEAK
        line = (b"<134>Oct  6 14:02:11 core-router firewall,info VPN-LEAK forward: in:bridge out:ether1-bell, "
                b"connection-state:new src-mac 3c:22:fb:00:00:42, proto TCP (SYN), 192.168.88.42:51515->"
                b"142.250.72.46:443, len 60")
        info = classify_log(*split_syslog(line))
        eq((info["kind"], info["prefix"], info["out_if"]), ("fw", "VPN-LEAK", "ether1-bell"), "parsed")
        d.on_fw(info, 1000.0)
        t = next(t for t in d.list() if t["rule"] == "vpn_leak")
        eq((t["subject"], t["severity"], t["status"]), ("192.168.88.42", "high", "open"), "one hit is a leak")
        ok("ether1-bell" in t["title"] and "VPN-LEAK" in t["summary"], "says where it tried to go: " + t["title"])
        eq([p["kind"] for p in t["proposals"]], ["kill_connections", "quarantine_host"], "drop its connections first")
        nat = ("VPN-LEAK forward: in:bridge out:ether1-bell, connection-state:new,snat proto UDP, "
               "192.168.88.42:5353->8.8.8.8:53, NAT (192.168.88.42:5353->203.0.113.7:5353)->8.8.8.8:53, len 72")
        d.on_fw(classify_log("firewall,info", nat), 1001.0)
        t = next(t for t in d.list() if t["rule"] == "vpn_leak")
        eq(t["count"], 2, "repeat hits grow one threat")
        ok("2 addresses" in t["summary"], t["summary"])
        # other prefixes are not leaks; the prefix list is a setting (case-insensitive)
        d.on_fw(classify_log("firewall,info", nat.replace("VPN-LEAK", "MCC-FWD").replace(".42", ".43")), 1002.0)
        ok(not any(x["subject"] == "192.168.88.43" for x in d.list() if x["rule"] == "vpn_leak"), "MCC-FWD is not a leak")
        d.cfg.update({"detect": {"leak_prefixes": ["KS-BELL"]}})
        d.on_fw(classify_log("firewall,info", nat.replace("VPN-LEAK", "ks-bell").replace(".42", ".44")), 1003.0)
        ok(any(x["subject"] == "192.168.88.44" for x in d.list() if x["rule"] == "vpn_leak"), "a custom prefix works")
        from mcc.server import clean_settings
        eq(clean_settings({"detect": {"leak_prefixes": [" VPN-LEAK ", "", "KS-BELL"]}}),
           {"detect": {"leak_prefixes": ["VPN-LEAK", "KS-BELL"]}}, "Settings keeps the prefixes as text, not ports")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_detect_state_rules():
    tmp = tempfile.mkdtemp()
    try:
        d, _ = _detector(tmp, quiet_s=60)
        d.on_devices([{"mac": "AA:00:00:00:00:01", "ip": "192.168.88.5"}], 1.0)
        ok(not d.list(), "first poll is the baseline")
        d.on_devices([{"mac": "AA:00:00:00:00:01", "ip": "192.168.88.5"}, {"mac": "AA:00:00:00:00:02", "ip": "192.168.88.6"}], 2.0)
        nd = d.list()[0]
        eq((nd["rule"], nd["target"]), ("new_device", "AA:00:00:00:00:02"), "new device")
        ok(d.mark_known("aa:00:00:00:00:02"), "mark known")
        eq(d.threats[nd["id"]]["status"], "resolved", "marking known resolves it")
        d.on_links("router", {"ether3": {"up": True}}, 10.0)
        d.on_links("router", {"ether3": {"up": False}}, 12.0)
        ld = next(t for t in d.list() if t["rule"] == "link_down")
        eq(ld["status"], "open", "link down")
        d.on_links("router", {"ether3": {"up": True}}, 14.0)
        eq(d.threats[ld["id"]]["status"], "resolved", "link back up resolves it")
        d.on_links("router", {"ether4": {"up": True}}, 10.0)
        d.on_links("router", {"ether4": {"up": False, "disabled": True}}, 12.0)
        ok(not any(t["key"] == "router:ether4" for t in d.list()), "disabling a port isn't a link failure")
        for p in range(15):
            d.on_fw({"src": "203.0.113.1", "dst": "198.51.100.2", "dport": p + 1, "proto": "TCP"}, 100.0)
        d.tick(100.0 + 61)
        sc = next(t for t in d.list() if t["rule"] == "scan")
        eq(sc["status"], "quiet", "goes quiet after quiet_s")
        # history survives a restart, but nothing stays 'open' that MCC wasn't watching
        d.on_fw({"src": "203.0.113.1", "dst": "198.51.100.2", "dport": 99, "proto": "TCP"}, 200.0)
        d2, _ = _detector(tmp, quiet_s=60)
        ok(d2.threats, "threats reloaded")
        ok(all(t["status"] != "open" for t in d2.threats.values()), "reloaded threats are not open")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_ignore_false_positives():
    tmp = tempfile.mkdtemp()
    try:
        d, events = _detector(tmp, fanout_peers=5)
        now = time.time()

        def scan(src, base, n=15):
            for p in range(n):
                d.on_fw({"src": src, "dst": "198.51.100.2", "dport": base + p, "proto": "TCP"}, now)

        scan("203.0.113.9", 1000)
        t = next(x for x in d.list() if x["rule"] == "scan")
        # exact: this rule + this key
        sup = d.suppress(rule="scan", scope="exact", key=t["key"], note="our own pentest box", threat_id=t["id"])
        eq(d.threats[t["id"]]["status"], "ignored", "the threat it came from is set aside")
        eq(d.threats[t["id"]]["ignored_by"], sup["id"], "linked to the rule")
        n_events = len(events)
        scan("203.0.113.9", 5000, 30)
        eq(d.threats[t["id"]]["status"], "ignored", "recurrence stays ignored")
        eq(len(events), n_events, "nothing raised or published")
        ok(d.suppressions[0]["hits"] >= 30, "silenced events are counted")
        eq(d.level(now), "calm", "ignored threats don't raise the threat level")
        ok("203.0.113.9" not in d.subject_threats(), "nor mark the address on the map")
        scan("203.0.113.10", 1000)
        ok(any(x["subject"] == "203.0.113.10" and x["status"] == "open" for x in d.list()),
           "an exact ignore doesn't cover another address")
        for i in range(5):
            d.on_login("203.0.113.9", "admin", "ssh", False, now + i)
        ok(any(x["rule"] == "login" and x["subject"] == "203.0.113.9" for x in d.list()),
           "nor another rule for the same address")
        # subject: one rule, anything involving a network
        d.suppress(rule="fanout", scope="subject", subject="192.168.88.0/28", note="backup clients")
        base = {"dir": "out", "proto_name": "TCP", "flags": 0x1A, "bytes": 100, "packets": 2, "duration": 1.0}
        for i in range(6):
            d.on_flow(dict(base, src="192.168.88.5", local="192.168.88.5", dst="45.0.0.{}".format(i),
                           remote="45.0.0.{}".format(i), sport=40000 + i, dport=443), now)
        ok(not any(x["rule"] == "fanout" for x in d.list()), "network-wide subject ignore covers the host")
        # subject_any: every rule for an address
        d.suppress(rule="*", scope="subject_any", subject="203.0.113.10", note="trusted")
        eq(next(x for x in d.list() if x["subject"] == "203.0.113.10")["status"], "ignored", "existing threats set aside")
        # validation
        for bad in ({"rule": "scan", "scope": "exact"}, {"rule": "scan", "scope": "subject", "subject": "nope"},
                    {"rule": "nope", "scope": "subject", "subject": "1.2.3.4"},
                    {"rule": "scan", "scope": "everything", "subject": "1.2.3.4"},
                    {"rule": "scan", "scope": "subject", "subject": "1.2.3.4", "duration": "1y"}):
            try:
                d.suppress(**bad)
                raise AssertionError("accepted {}".format(bad))
            except ValueError:
                pass
        # rules persist, removal makes it alert again
        d2, _ = _detector(tmp, fanout_peers=5)
        eq(len(d2.suppressions), 3, "ignore rules survive a restart")
        d2.unsuppress(sup["id"])
        eq(d2.threats[t["id"]]["status"], "resolved", "removing the rule un-ignores its threat")
        scan_d2 = lambda: [d2.on_fw({"src": "203.0.113.9", "dst": "198.51.100.2", "dport": 7000 + p, "proto": "TCP"}, now)
                           for p in range(15)]
        scan_d2()
        eq(d2.threats[t["id"]]["status"], "open", "and it alerts again when it recurs")
        # expiry
        x = d2.suppress(rule="scan", scope="subject", subject="203.0.113.50", duration="24h")
        d2.suppressions[-1]["expires"] = time.time() - 1
        d2.tick()
        ok(all(s["id"] != x["id"] for s in d2.suppressions), "expired rules are dropped")
        log = (Path(tmp) / "ignore.log.jsonl").read_text(encoding="utf-8")
        ok('"added"' in log and '"removed"' in log and '"expired"' in log, "every change is logged")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_bulk_threat_actions():
    tmp = tempfile.mkdtemp()
    try:
        d, _ = _detector(tmp)
        now = time.time()
        d.on_devices([], now)  # establish the baseline so the next call's devices count as "new"
        d.on_devices([{"mac": "AA:00:00:00:00:0{}".format(i + 1), "ip": "192.168.88.{}".format(10 + i)}
                     for i in range(3)], now)
        lows = [t["id"] for t in d.list() if t["rule"] == "new_device"]
        eq(len(lows), 3, "three new-device (low) threats")
        med = d.raise_threat("cpu", "router", "medium", "Router CPU high", "x", now)
        # the Detector's own bulk primitives don't filter by severity -- that's the HTTP layer's job (see t_server_security)
        updated, skipped = d.bulk_set_status(lows + [med["id"]], "acknowledged")
        eq(len(updated), 4, "bulk acknowledge updates every eligible (open) threat")
        ok(all(d.threats[i]["status"] == "acknowledged" for i in lows), "lows acknowledged")
        eq(d.threats[med["id"]]["status"], "acknowledged", "medium one too, at this layer")
        updated2, skipped2 = d.bulk_set_status(lows, "acknowledged")
        eq((len(updated2), len(skipped2)), (0, 3), "already-acknowledged threats are skipped, not re-applied")
        updated3, _ = d.bulk_set_status(lows, "resolved")
        eq(len(updated3), 3, "bulk resolve")
        ok(all(d.threats[i]["status"] == "resolved" for i in lows), "all resolved")
        # bulk ignore: one exact rule per threat, a single suppressions save/broadcast
        d.on_devices([{"mac": "AA:00:00:00:00:1{}".format(i + 1), "ip": "192.168.88.{}".format(20 + i)}
                     for i in range(3)], now)
        fresh = [t["id"] for t in d.list() if t["rule"] == "new_device" and t["status"] == "open"]
        eq(len(fresh), 3, "three fresh new-device threats")
        results, skipped4 = d.bulk_ignore(fresh, note="known devices, added in bulk")
        eq((len(results), len(skipped4)), (3, 0), "one ignore rule created per threat")
        eq(len(d.suppressions), 3, "three new exact ignore rules")
        ok(all(x["scope"] == "exact" for x in d.suppressions), "bulk ignore only ever uses scope 'exact'")
        ok(all(d.threats[i]["status"] == "ignored" for i in fresh), "all three now ignored")
        results2, skipped5 = d.bulk_ignore(fresh)
        eq((len(results2), len(skipped5)), (0, 3), "already-ignored threats are skipped on a second bulk ignore")
        # unknown ids are reported, not raised
        _, skipped6 = d.bulk_set_status(["T99999"], "resolved")
        eq(skipped6, [{"id": "T99999", "reason": "no such threat"}], "unknown id reported")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_threats_bulk_api():
    with Env() as e:
        httpd, _ = make_server(e.hub, "127.0.0.1", 0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = httpd.server_address[1]
        try:
            now = time.time()
            low1 = e.hub.detector.raise_threat("new_device", "AA:00:00:00:00:21", "low", "New device", "x", now,
                                               subject="192.168.88.41", target="AA:00:00:00:00:21")
            low2 = e.hub.detector.raise_threat("new_device", "AA:00:00:00:00:22", "low", "New device", "x", now,
                                               subject="192.168.88.42", target="AA:00:00:00:00:22")
            med = e.hub.detector.raise_threat("watchport", "192.168.88.21:6667", "medium", "IRC", "x", now,
                                              subject="192.168.88.21", role="host")
            ids = [low1["id"], low2["id"], med["id"]]
            st, _, _ = _req(port, "POST", "/api/threats/bulk", {"ids": ids, "action": "acknowledged"})
            eq(st, 403, "bulk needs X-MCC like every other change")
            st, r, _ = _req(port, "POST", "/api/threats/bulk", {"ids": ids, "action": "acknowledged"}, {"X-MCC": "1"})
            eq(st, 200, "bulk acknowledge")
            eq(len(r["updated"]), 2, "only the two low threats are acknowledged")
            eq({t["id"] for t in r["updated"]}, {low1["id"], low2["id"]}, "the medium one is left alone")
            eq(r["skipped"], [{"id": med["id"], "reason": "no longer low severity"}], "medium one reported as skipped")
            eq(e.hub.detector.threats[med["id"]]["status"], "open", "medium threat untouched by the bulk action")
            st, r2, _ = _req(port, "POST", "/api/threats/bulk",
                             {"ids": [low1["id"], low2["id"]], "action": "ignore", "duration": "7d", "note": "batch"},
                             {"X-MCC": "1"})
            eq(st, 200, "bulk ignore")
            eq(len(r2["results"]), 2, "two ignore rules created")
            ok(all(x["ignore"]["scope"] == "exact" and x["ignore"]["note"] == "batch" for x in r2["results"]),
               "exact scope, note carried through")
            st, lst, _ = _req(port, "GET", "/api/ignore")
            eq(len(lst["rules"]), 2, "both rules listed")
            st, _, _ = _req(port, "POST", "/api/threats/bulk", {"ids": [], "action": "acknowledged"}, {"X-MCC": "1"})
            eq(st, 400, "empty ids rejected")
            st, _, _ = _req(port, "POST", "/api/threats/bulk", {"ids": [med["id"]], "action": "nope"}, {"X-MCC": "1"})
            eq(st, 400, "bad action rejected")
        finally:
            httpd.shutdown()
            httpd.server_close()


def _mmdb_bytes(prefixes):
    """A minimal MaxMind DB (IPv4 tree, 24-bit records) for the reader tests.
    prefixes: [(cidr, record dict | ('ptr', index of an earlier record))]"""
    def hdr(typ, size):
        out = bytes([(typ << 5 if typ <= 7 else 0) | (size if size < 29 else 29)])
        if typ > 7:
            out += bytes([typ - 7])
        if size >= 29:
            out += bytes([size - 29])
        return out

    def enc(v):
        if isinstance(v, bool):
            return hdr(14, int(v))
        if isinstance(v, dict):
            return hdr(7, len(v)) + b"".join(enc(k) + enc(x) for k, x in v.items())
        if isinstance(v, str):
            b = v.encode()
            return hdr(2, len(b)) + b
        if isinstance(v, float):
            return hdr(3, 8) + struct.pack(">d", v)
        if isinstance(v, int):
            b = v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big")
            return hdr(6, len(b)) + b
        if isinstance(v, list):
            return hdr(11, len(v)) + b"".join(enc(x) for x in v)
        raise TypeError(v)

    data, offsets = b"", []
    for _, rec in prefixes:
        offsets.append(len(data))
        if isinstance(rec, tuple):  # a pointer to an earlier record (exercises pointer decoding)
            data += bytes([0x20 | 0x00, offsets[rec[1]]]) if offsets[rec[1]] < 256 else b""
        else:
            data += enc(rec)
    nodes = [[None, None]]
    for i, (cidr, _) in enumerate(prefixes):
        net = ipaddress.ip_network(cidr)
        bits = int(net.network_address)
        node = 0
        for k in range(net.prefixlen):
            bit = (bits >> (31 - k)) & 1
            if k == net.prefixlen - 1:
                nodes[node][bit] = ("data", offsets[i])
            else:
                if not isinstance(nodes[node][bit], int):
                    nodes.append([None, None])
                    nodes[node][bit] = len(nodes) - 1
                node = nodes[node][bit]
    n = len(nodes)

    def rec(v):
        if v is None:
            return n
        if isinstance(v, tuple):
            return n + 16 + v[1]
        return v
    tree = b"".join(rec(l).to_bytes(3, "big") + rec(r).to_bytes(3, "big") for l, r in nodes)
    meta = enc({"node_count": n, "record_size": 24, "ip_version": 4, "database_type": "Test-City",
                "build_epoch": 1790000000, "description": {"en": "test db"}, "languages": ["en"],
                "binary_format_major_version": 2, "binary_format_minor_version": 0})
    return tree + b"\x00" * 16 + data + b"\xab\xcd\xefMaxMind.com" + meta


@test
def t_geo_reader_and_locator():
    from mcc.geo import MMDB, Geo, normalise
    tmp = Path(tempfile.mkdtemp())
    try:
        city = {"city": {"names": {"en": "Ashburn"}}, "country": {"iso_code": "US", "names": {"en": "United States"}},
                "location": {"latitude": 39.04, "longitude": -77.49}, "subdivisions": [{"names": {"en": "Virginia"}}]}
        (tmp / "geo").mkdir()
        db_path = tmp / "geo" / "test-city.mmdb"
        db_path.write_bytes(_mmdb_bytes([("52.216.0.0/16", city), ("45.57.0.0/16", {"country": {"iso_code": "DE"}}),
                                         ("17.0.0.0/8", ("ptr", 0))]))
        db = MMDB(db_path)
        eq(db.meta["database_type"], "Test-City", "metadata")
        g = normalise(db.lookup("52.216.8.1"))
        eq((g["city"], g["cc"], g["region"], g["lat"], g["precision"]), ("Ashburn", "US", "Virginia", 39.04, "city"),
           "city record")
        de = normalise(db.lookup("45.57.40.1"))
        eq((de["cc"], de["country"], de["precision"]), ("DE", "Germany", "country"), "country-only -> label point")
        eq(normalise(db.lookup("17.253.144.10"))["city"], "Ashburn", "pointer record decoded")
        eq(db.lookup("8.8.8.8"), None, "not in the database")
        ipinfo = normalise({"country_code": "JP", "country": "Japan", "asn": "AS2497"})
        eq((ipinfo["cc"], ipinfo["precision"]), ("JP", "country"), "IPinfo-style record")
        try:
            bad = tmp / "bad.mmdb"
            bad.write_bytes(b"not a database")
            MMDB(bad)
            raise AssertionError("garbage accepted")
        except Exception as e:
            ok("MaxMind" in str(e), "clear error for a non-mmdb file")

        cfg = Config(tmp)
        geo = Geo(cfg, tmp)
        ok(geo.db is not None, "newest .mmdb in data/geo is picked up")
        eq(geo.locate("192.168.1.5"), None, "LAN addresses are never looked up")
        eq(geo.locate("52.216.8.1")["city"], "Ashburn", "locate")
        ok("52.216.8.1" in geo.cache, "cached")
        eq(geo.home(["52.216.1.1"])["source"], "router's public address", "home from the WAN address")
        cfg.update({"geo": {"home": {"lat": 51.5, "lon": -0.12, "label": "London"}}})
        eq(geo.home(["52.216.1.1"])["label"], "London", "home override wins")
        geo2 = Geo(Config(tmp / "empty"), tmp / "empty", demo=sim.demo_geo)
        eq(geo2.locate("45.57.40.1")["city"], "Chicago", "demo fallback without a database")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_geo_download():
    """The opt-in database download, against a local stand-in for download.db-ip.com."""
    import gzip
    import http.server
    import mcc.geo as geomod
    tmp = Path(tempfile.mkdtemp())
    payload = gzip.compress(_mmdb_bytes([("52.216.0.0/16", {"country": {"iso_code": "US"}})]))
    hits = []

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            hits.append(self.path)
            if "city" in self.path and len(hits) == 1:  # this month's file isn't out yet -> falls back a month
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    old = geomod.DBIP_URL
    geomod.DBIP_URL = "http://127.0.0.1:%d/dbip-{edition}-lite-{month}.mmdb.gz" % srv.server_address[1]
    try:
        geo = geomod.Geo(Config(tmp), tmp)
        eq(geo.db, None, "no database to start with")
        done = []
        geo.start_download("city", on_done=lambda: done.append(1))
        ok(wait_for(lambda: geo.download["state"] in ("done", "error"), 10), "download finishes")
        eq(geo.download["state"], "done", "installed: {}".format(geo.download.get("error")))
        eq(len(hits), 2, "tried this month, fell back to last month")
        ok((tmp / "geo" / "dbip-city-lite.mmdb").exists() and geo.db is not None, "loaded")
        eq(geo.locate("52.216.8.1")["cc"], "US", "lookups work right away")
        ok(done, "callback fired")
        ok(not list((tmp / "geo").glob("*.part")), "temp files cleaned up")
        try:
            geo.start_download("planet")
            raise AssertionError("bad edition")
        except ValueError:
            pass
    finally:
        geomod.DBIP_URL = old
        srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_geo_in_snapshot():
    with Env() as e:
        e.hub.geo.demo = sim.demo_geo
        snap = wait_for(lambda: (lambda s: s if s["traffic"]["peers"] else None)(e.hub.snapshot()), 10)
        g = snap["geo"]
        eq((g["home"]["city"], g["source"]), ("Dallas", "demo"), "home located from the router's public address")
        ok(g["located"] == g["peers"] > 0, "every peer located")
        ok(all(p["geo"] for p in snap["traffic"]["peers"]), "peers carry their location")
        ok(g["countries"] and g["countries"][0]["cc"] == "US", "rolled up by country")
        eq(e.hub.host_view("45.57.40.1")["geo"]["city"], "Chicago", "host drawer gets the location")


@test
def t_pins():
    from mcc.pins import Pins
    with Env() as e:
        e.hub.geo.demo = sim.demo_geo
        snap = wait_for(lambda: (lambda s: s if len(s["traffic"]["hosts"]) > 3 and e.hub.devices else None)(e.hub.snapshot()), 10)
        quiet = snap["traffic"]["hosts"][-1]["ip"]
        lst = e.hub.set_pin(quiet, True)
        eq([x["ip"] for x in lst], [quiet], "pinned")
        ok(lst[0]["mac"], "a LAN pin remembers the device's MAC")
        snap = e.hub.snapshot()
        eq((snap["traffic"]["hosts"][0]["ip"], snap["traffic"]["hosts"][0]["pinned"]), (quiet, True), "a pinned host leads the list")
        mine = [p for p in snap["traffic"]["pairs"] if quiet in (p["local"], p["remote"])]
        if mine:
            ok(quiet in (snap["traffic"]["pairs"][0]["local"], snap["traffic"]["pairs"][0]["remote"]),
               "its conversations come first")
        # an address with no traffic at all is still listed, marked idle
        e.hub.set_pin("203.0.113.200", True)
        peers = e.hub.snapshot()["traffic"]["peers"]
        eq((peers[0]["ip"], peers[0]["pinned"], peers[0].get("idle")), ("203.0.113.200", True, True), "a quiet pinned peer is listed first")
        h = e.hub.host_view(quiet)
        ok(h["pinned"], "the drawer knows it is pinned")
        far = e.hub.host_view(snap["traffic"]["hosts"][1]["ip"])
        ok(any(p.get("other_geo") for p in far["pairs"]), "each path says where it goes")
        # kept on disk; a LAN pin follows its MAC to a new address
        again = Pins(e.dir)
        mac = lst[0]["mac"]
        moved = again.resolve(lambda m: "192.168.88.250" if m == mac else None)
        ok("192.168.88.250" in moved and quiet not in moved, "a pin follows its device to a new address")
        ok("203.0.113.200" in moved, "Internet pins kept as they are")
        e.hub.set_pin(quiet, False)
        eq([x["ip"] for x in e.hub.pins_list()], ["203.0.113.200"], "unpinned")
        try:
            e.hub.set_pin("not-an-ip", True)
            ok(False, "a bad address is refused")
        except ValueError:
            pass
        httpd, _ = make_server(e.hub, "127.0.0.1", 0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = httpd.server_address[1]
        try:
            st, _, _ = _req(port, "POST", "/api/pins", {"ip": "8.8.8.8"})
            eq(st, 403, "pinning needs the X-MCC header like every change")
            st, body, _ = _req(port, "POST", "/api/pins", {"ip": "8.8.8.8", "pinned": True}, {"X-MCC": "1"})
            eq(st, 200, "pin over the API")
            ok("8.8.8.8" in [x["ip"] for x in body["pins"]], "and it is listed")
            st, _, _ = _req(port, "POST", "/api/pins", {"ip": "nope"}, {"X-MCC": "1"})
            eq(st, 400, "bad address -> 400")
            st, body, _ = _req(port, "GET", "/api/state")
            ok("8.8.8.8" in [x["ip"] for x in body["pins"]], "the console gets the pins with its state")
        finally:
            httpd.shutdown()
            httpd.server_close()


@test
def t_names_survive_restart():
    from mcc.names import NameMemory
    with Env() as e:
        named = wait_for(lambda: dict(e.hub.ip_names), 10)
        ip, name = next(iter(named.items()))
        e.hub.name_memory.save()
        fresh = Hub(e.cfg, e.dir)  # a restart: not connected to the router yet
        eq(fresh.name_of(ip), name, "a device keeps its name after a restart, before the router is reconnected")
        e.hub.dns_names = {}
        eq(e.hub.name_of(ip), name, "live names win, remembered ones fill the gaps")
        m = NameMemory(e.dir / "n2")
        m.remember("dns", {"203.0.113.9": "old.example"}, now=time.time() - 7 * 3600)
        m.remember("dns", {"203.0.113.10": "new.example"})
        eq((m.get("203.0.113.9"), m.get("203.0.113.10")), ("", "new.example"), "DNS names are forgotten after 6 h")
        m.remember("device", {"192.168.88.9": "printer"})
        m.remember("dns", {"192.168.88.9": "printer.lan.example"})
        eq(m.get("192.168.88.9"), "printer", "a device name beats a DNS name")


@test
def t_vlanconf_collect():
    """The VLAN configuration is read from the router in one snapshot; a table the device won't give leaves it
    empty and is noted, it doesn't fail the read."""
    from mcc import vlanconf
    from mcc.routeros import RouterOSError
    with Env() as e:
        snap = vlanconf.collect(e.ros())
        eq(snap["identity"], "core-router", "who it is")
        eq([b["name"] for b in snap["bridges"]], ["bridge"], "the bridge")
        eq(snap["bridges"][0]["vlan-filtering"], "true", "with VLAN filtering on")
        eq([(v["name"], v["vlan-id"], v["interface"]) for v in snap["vlans"]], [("vlan20-iot", "20", "bridge")], "VLAN interfaces")
        eq((snap["bridge_vlans"][0]["vlan-ids"], snap["bridge_vlans"][0]["tagged"]), ("20", "bridge,sfp-sfpplus1"), "the bridge VLAN table")
        ok(any(a["interface"] == "vlan20-iot" for a in snap["addresses"]), "addresses, to tie a VLAN to its gateway")
        ok(snap["rates"].get("sfp-sfpplus1") == "10G", "link rates by port")
        ok("bonding" in snap["errors"] and snap["bonding"] == [], "a table the router lacks: empty, and noted")

        class Refusing:
            def get(self, path, params=None):
                raise RouterOSError("Unauthorized", 401)
        try:
            vlanconf.collect(Refusing())
            ok(False, "a refused sign-in must raise")
        except RouterOSError as err:
            eq(err.status, 401, "a refused sign-in is raised, not hidden")


@test
def t_vlanconf_hub_and_api():
    """The hub keeps the router's VLAN configuration fresh and serves it at /api/vlanconf, read-only."""
    with Env() as e:
        e.hub._poll_vlanconf(e.hub.ros, time.time())
        v = e.hub.vlan_view()
        eq(v["router"]["identity"], "core-router", "the router's snapshot")
        eq(v["switches"], [], "no RouterOS switches in the demo: the SwOS ones have no VLAN API")
        httpd, _ = make_server(e.hub, "127.0.0.1", 0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = httpd.server_address[1]
        try:
            st, body, _ = _req(port, "GET", "/api/vlanconf")
            ok(st == 200 and body["router"]["bridges"][0]["name"] == "bridge", "GET /api/vlanconf")
            st, _, _ = _req(port, "POST", "/api/vlanconf", {}, {"X-MCC": "1"})
            ok(st >= 400, "and nothing can be written through it")
        finally:
            httpd.shutdown()


@test
def t_vlanconf_routeros_switch():
    """A RouterOS switch reads its VLAN configuration the same way (the simulated router stands in for one)."""
    from mcc.rosswitch import RouterOSSwitch
    with Env() as e:
        sw = RouterOSSwitch("127.0.0.1:{}".format(e.router.server_address[1]), "admin", "demo", "http")
        try:
            snap = sw.vlan_config()
            eq(snap["bridge_vlans"][0]["vlan-ids"], "20", "the switch's bridge VLAN table")
            ok(snap["interfaces"], "and its interfaces")
        finally:
            sw.close()


def _vlan_net(fixed=False, with_swos=False):
    """A router, a core switch and an office switch, as the VLAN tables of RouterOS report them. The broken version
    has four faults, found by hand on a real network: VLAN 20 stops at the office switch's uplink, the link between the
    switches has MTU 9000 on one end and 1500 on the other, VLAN 30 is tagged toward a switch that doesn't use it,
    and VLAN 30's gateway is disabled while a port still puts devices in it. `fixed` repairs all four."""
    def snap(name, ports, bport, bvlans, vlans=(), addrs=(), mtu=None):
        return {"identity": name, "board": "x", "version": "7.16", "errors": {}, "rates": {},
                "interfaces": [{"name": p, "type": "ether", "running": "true", "disabled": "false",
                                "mtu": str((mtu or {}).get(p, 1500))} for p in ports],
                "bridges": [{"name": "bridge", "vlan-filtering": "true", "pvid": "1", "disabled": "false"}],
                "bridge_ports": [{"interface": p, "bridge": "bridge", "pvid": str(pv), "frame-types": ft, "disabled": "false"}
                                 for p, pv, ft in bport],
                "bridge_vlans": [{"bridge": "bridge", "vlan-ids": ids, "tagged": t, "untagged": u, "disabled": "false",
                                  "dynamic": "false"} for ids, t, u in bvlans],
                "vlans": [{"name": n, "vlan-id": str(v), "interface": "bridge", "disabled": d, "comment": c}
                          for n, v, c, d in vlans],
                "addresses": [{"address": a, "interface": i, "disabled": "false"} for a, i in addrs],
                "dhcp_servers": [], "pools": [], "hosts": [], "bonding": []}
    trunk = "admit-only-vlan-tagged"
    gw30 = "false" if fixed else "true"
    router = snap("gw", ["sfp1", "ether3"], [("sfp1", 1, trunk), ("ether3", 30, "admit-all")],
                  [("10", "bridge,sfp1", ""), ("20", "bridge,sfp1", ""), ("30", "bridge,sfp1", "ether3")],
                  [("vlan10", 10, "Lab", "false"), ("vlan20", 20, "", "false"), ("vlan30", 30, "Guest", gw30)],
                  [("192.168.10.1/24", "vlan10"), ("192.168.20.1/24", "vlan20"), ("192.168.30.1/24", "vlan30")])
    if fixed:
        router["bridge_vlans"][2]["tagged"] = "bridge"  # not sent toward the core: it doesn't use VLAN 30
    core_ports = ["sfpA", "sfpB", "ether1"] + (["sfpC"] if with_swos else [])
    core_bv = [("10", "bridge,sfpA,sfpB" + (",sfpC" if with_swos else ""), "ether1"), ("20", "bridge,sfpA,sfpB", "")]
    core = snap("core", core_ports, [("sfpA", 1, trunk), ("sfpB", 1, trunk), ("ether1", 10, "admit-all")]
                + ([("sfpC", 1, trunk)] if with_swos else []), core_bv, mtu={"sfpB": 9000})
    office = snap("office", ["sfpU", "ether1"], [("sfpU", 1, trunk), ("ether1", 20, "admit-all")],
                  [("10", "sfpU", ""), ("20", "sfpU" if fixed else "", "ether1")], mtu={"sfpU": 9000 if fixed else 1500})
    devices = [{"key": "router", "name": "gw", "role": "router", "status": "ok", "snapshot": router},
               {"key": "core", "name": "core", "role": "switch", "status": "ok", "snapshot": core},
               {"key": "office", "name": "office", "role": "switch", "status": "ok", "snapshot": office}]
    links = [{"id": "L1", "a": {"dev": "router", "port": "sfp1"}, "b": {"dev": "core", "port": "sfpA"}},
             {"id": "L2", "a": {"dev": "core", "port": "sfpB"}, "b": {"dev": "office", "port": "sfpU"}}]
    if with_swos:
        devices.append({"key": "swos", "name": "swos", "role": "switch", "status": "ok", "snapshot": None})
        links.append({"id": "L3", "a": {"dev": "core", "port": "sfpC"}, "b": {"dev": "swos", "port": "Port1"}})
    return devices, links


@test
def t_vlans_analysis_finds_the_faults():
    from mcc.vlans import analyze
    out = analyze(*_vlan_net())
    issues = {(i["code"], i["vlan"]): i for i in out["issues"]}
    ok(("vlan-break", 20) in issues and "office sfpU" in issues[("vlan-break", 20)]["title"], "VLAN 20 stops at the office uplink")
    eq(issues[("vlan-break", 20)]["links"], ["L2"], "and the issue names the link")
    ok(any(i["code"] == "mtu-mismatch" and i["links"] == ["L2"] for i in out["issues"]), "MTU 9000 vs 1500 on the switch link")
    ok(("dangling-tag", 30) in issues, "VLAN 30 tagged toward a switch that doesn't use it")
    ok(("dead-gateway", 30) in issues and issues[("dead-gateway", 30)]["sev"] == "warn", "VLAN 30's gateway is off but a port uses it")
    v = {x["id"]: x for x in out["vlans"]}
    eq(sorted(v), [10, 20, 30], "VLAN 1 is only the default: not listed")
    eq((v[10]["status"], v[20]["status"], v[30]["status"]), ("ok", "error", "warn"), "status per VLAN")
    eq(v[10]["links"], {"L1": "tagged", "L2": "tagged"}, "VLAN 10 crosses both links")
    eq((v[20]["links"]["L1"], v[20]["links"]["L2"]), ("tagged", "broken"), "VLAN 20 breaks on the second link")
    eq(v[10]["name"], "Lab", "named from the gateway's comment")
    eq(v[10]["subnets"], ["192.168.10.0/24"], "and its subnet")
    ok(not any(i["code"] == "vlan-isolated" for i in out["issues"]), "a break isn't also reported as isolation")
    ports = {p["name"]: p for p in {d["key"]: d for d in out["devices"]}["office"]["ports"]}
    eq((ports["sfpU"]["tagged"], ports["ether1"]["untagged"]), ([10], [20]), "per-port membership for the detail view")
    eq(ports["sfpU"]["peer"], {"dev": "core", "port": "sfpB", "link": "L2"}, "and what's on the other end")


@test
def t_vlans_analysis_clean_network():
    from mcc.vlans import analyze
    out = analyze(*_vlan_net(fixed=True))
    eq([(i["code"], i["vlan"]) for i in out["issues"] if i["sev"] != "info"], [], "nothing to fix once the four are repaired")
    eq({v["id"]: v["status"] for v in out["vlans"]}, {10: "ok", 20: "ok", 30: "ok"}, "every VLAN reads ok")
    eq({v["id"]: v["links"]["L2"] for v in out["vlans"]}[20], "tagged", "VLAN 20 now crosses the office link")


@test
def t_vlans_unread_device_is_not_a_break():
    """A device MCC can't read (SwOS) ends a VLAN's path as 'edge'; nobody knows what is beyond it."""
    from mcc.vlans import analyze
    out = analyze(*_vlan_net(fixed=True, with_swos=True))
    v = {x["id"]: x for x in out["vlans"]}
    eq(v[10]["links"]["L3"], "edge", "VLAN 10 reaches the unread switch")
    eq(v[10]["devices"]["swos"], "edge", "which is shown as the end of the path")
    ok(not any(i["code"] in ("vlan-break", "vlan-isolated") for i in out["issues"]), "and nothing is called broken")


@test
def t_vlans_second_cable_is_not_a_break():
    """Two switches cabled twice: VLAN 20 crosses the 10G link, not the management cable. Nothing is broken."""
    from mcc.vlans import analyze
    devices, links = _vlan_net(fixed=True)
    core, office = devices[1]["snapshot"], devices[2]["snapshot"]
    for snap in (core, office):
        snap["interfaces"].append({"name": "m1", "type": "ether", "running": "true", "disabled": "false", "mtu": "1500"})
        snap["bridge_ports"].append({"interface": "m1", "bridge": "bridge", "pvid": "1", "frame-types": "admit-only-vlan-tagged",
                                     "disabled": "false"})
    core["bridge_vlans"][1]["tagged"] += ",m1"  # the core's end of the management cable is a member of VLAN 20; the office's isn't
    links.append({"id": "L9", "a": {"dev": "core", "port": "m1"}, "b": {"dev": "office", "port": "m1"}})
    out = analyze(devices, links)
    v = {x["id"]: x for x in out["vlans"]}
    eq((v[20]["links"]["L2"], v[20]["links"]["L9"]), ("tagged", "absent"), "the data link carries it; the other cable doesn't, and that's fine")
    ok(not any(i["code"] in ("vlan-break", "dangling-tag") for i in out["issues"]), "no issue for it")
    out = analyze(devices, [l for l in links if l["id"] != "L2"])  # without the data link, the same cable is a real break
    ok(any(i["code"] == "vlan-break" and i["vlan"] == 20 for i in out["issues"]), "with no other cable, it is a break")


@test
def t_vlans_break_advice():
    """Where a VLAN stops, the advice is the right kind of port: a trunk (tagged) toward a switch whose own end has VLAN
    filtering off, which says nothing about how the VLAN is carried; untagged only when the other end sends it untagged."""
    from mcc.vlans import analyze
    devices, links = _vlan_net()
    out = analyze(devices, links)
    brk = next(i for i in out["issues"] if i["code"] == "vlan-break")
    ok("as tagged" in brk["detail"], "VLAN 20 is tagged on the core's end: add it tagged")
    devices, links = _vlan_net()
    devices[1]["snapshot"]["bridges"][0]["vlan-filtering"] = "false"  # the core passes every VLAN
    brk = next(i for i in analyze(devices, links)["issues"] if i["code"] == "vlan-break")
    ok("as tagged" in brk["detail"] and "as untagged" not in brk["detail"], "a switch with filtering off doesn't make it 'untagged'")
    devices, links = _vlan_net(fixed=True)
    bv = devices[1]["snapshot"]["bridge_vlans"][0]  # VLAN 10: the router sends it tagged, the core takes it untagged on that port
    bv.update(tagged="bridge,sfpB", untagged="ether1,sfpA")
    mm = next(i for i in analyze(devices, links)["issues"] if i["code"] == "tag-mismatch")
    ok("whether it is tagged" in mm["detail"] and "is is" not in mm["detail"], "the tagged/untagged message reads properly")


@test
def t_vlans_expected_issues():
    """An issue marked expected (an isolation on purpose) stays listed, is flagged, and stops counting against its VLAN."""
    from mcc.vlans import analyze
    devices, links = _vlan_net()
    base = analyze(devices, links)
    brk = next(i for i in base["issues"] if i["code"] == "vlan-break")
    eq(({x["id"]: x["status"] for x in base["vlans"]}[20], brk["expected"], brk["vlans"]), ("error", False, [20]), "a break is an error")
    out = analyze(devices, links, [brk["key"]])
    after = next(i for i in out["issues"] if i["key"] == brk["key"])
    eq((after["expected"], len(out["issues"]), {x["id"]: x["status"] for x in out["vlans"]}[20]), (True, len(base["issues"]), "ok"),
       "still listed, flagged, and VLAN 20 reads ok")
    eq({x["id"]: x["status"] for x in out["vlans"]}[30], "warn", "other VLANs are unaffected")
    eq(brk["key"], next(i for i in analyze(*_vlan_net())["issues"] if i["code"] == "vlan-break")["key"], "the key is the same on every refresh")


@test
def t_vlans_expected_api():
    with Env() as e:
        net = _vlan_net()
        e.hub.vlan_analysis = lambda: analyze(*net, e.hub.cfg.get("vlan_expected") or [])
        from mcc.vlans import analyze
        key = next(i["key"] for i in e.hub.vlan_analysis()["issues"] if i["code"] == "vlan-break")
        httpd, _ = make_server(e.hub, "127.0.0.1", 0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port, h = httpd.server_address[1], {"X-MCC": "1"}
        try:
            st, body, _ = _req(port, "POST", "/api/vlans/expect", {"key": "vlan-break|something that isn't there", "expected": True}, h)
            eq(st, 400, "a key the analysis doesn't produce is refused")
            st, body, _ = _req(port, "POST", "/api/vlans/expect", {"key": key, "expected": True}, h)
            eq((st, body["expected"]), (200, [key]), "marked expected")
            eq(e.hub.cfg.get("vlan_expected"), [key], "and kept in the settings")
            ok(next(i for i in e.hub.vlan_analysis()["issues"] if i["key"] == key)["expected"], "the analysis now says so")
            st, body, _ = _req(port, "POST", "/api/vlans/expect", {"key": key, "expected": False}, h)
            eq((st, body["expected"]), (200, []), "and cleared again")
            st, _, _ = _req(port, "POST", "/api/vlans/expect", {"key": key, "expected": True})
            eq(st, 403, "like every POST, it needs the X-MCC header")
        finally:
            httpd.shutdown()


@test
def t_vlans_filtering_off():
    from mcc.vlans import analyze
    devices, links = _vlan_net(fixed=True)
    devices[1]["snapshot"]["bridges"][0]["vlan-filtering"] = "false"
    out = analyze(devices, links)
    ok(any(i["code"] == "no-vlan-filtering" for i in out["issues"]), "a VLAN table that isn't enforced is flagged")
    eq({x["id"]: x for x in out["vlans"]}[10]["links"]["L1"], "transparent", "and the link passes every VLAN")


@test
def t_vlans_unreadable_device():
    from mcc.vlans import analyze
    devices, links = _vlan_net(fixed=True)
    devices[2].update(status="error", message="timed out", snapshot=None)
    out = analyze(devices, links)
    ok(any(i["code"] == "not-read" and "office" in i["title"] for i in out["issues"]), "a switch that couldn't be read is reported")
    ok(not any(i["code"] == "vlan-break" for i in out["issues"]), "and nothing beyond it is called broken")


@test
def t_vlans_devices_sharing_a_name():
    """Three devices all called "MikroTik" (the default identity) are told apart by model, then by address."""
    from mcc.vlans import analyze
    devices, links = _vlan_net(fixed=True)
    for d, board, host in zip(devices, ("RB5009UG+S+", "CRS328-24P-4S+", "CRS328-24P-4S+"), ("10.0.0.1", "10.0.0.2", "10.0.0.3")):
        d.update(name="MikroTik", host=host)
        d["snapshot"]["board"] = board
    out = analyze(devices, links)
    names = [d["name"] for d in out["devices"]]
    eq(names, ["MikroTik (RB5009UG+S+)", "MikroTik (CRS328-24P-4S+) (10.0.0.2)", "MikroTik (CRS328-24P-4S+) (10.0.0.3)"],
       "by model, and by address where two share a model")
    eq(devices[0]["name"], "MikroTik", "the caller's list is left alone")
    devices[1].update(name="core")
    ok(analyze(devices, links)["devices"][1]["name"] == "core", "a device with its own name keeps it")


def _cabling_net():
    """The network from the live bug report: a router, a CRS328 and a CRS504. The two switches are cabled twice: a 10G
    data uplink (CRS328 sfp-sfpplus3 to CRS504 qsfp28-4-1) and a 100M management cable (ether23 to ether1). MNDP is
    forwarded, so the router also hears the CRS504 as if it were next door, and the CRS504 hears the router."""
    def dev(key, name, host, macs, ports):
        return {"key": key, "name": name, "host": host, "macs": set(macs),
                "ports": {p: {"comment": c, "speed": sp, "running": True, "mtu": 1500} for p, c, sp in ports}}
    devices = [
        dev("router", "RB5009", "10.10.10.1", ["48:A9:8A:00:00:01", "48:A9:8A:00:00:02"],
            [("sfp-sfpplus1", "to CRS328", "10G"), ("ether7", "", "1G")]),
        dev("sw:sw7", "CRS328", "10.10.10.2", ["DC:2C:6E:00:07:00", "DC:2C:6E:00:07:23", "DC:2C:6E:00:07:31", "DC:2C:6E:00:07:33"],
            [("sfp-sfpplus1", "Uplink RB5009", "10G"), ("sfp-sfpplus3", "Uplink CRS504", "10G"), ("ether23", "", "100M")]),
        dev("sw:sw8", "CRS504", "10.10.10.3", ["F4:1E:57:00:08:00", "F4:1E:57:00:08:01", "F4:1E:57:00:08:41"],
            [("ether1", "", "100M"), ("qsfp28-4-1", "10GB Uplink CRS328", "10G"), ("qsfp28-1-1", "EPYC 1 - Link A", "25G")])]
    nb = lambda iface, mac, name, **kw: dict({"interface": iface, "mac-address": mac, "interface-name": name,  # noqa: E731
                                              "platform": "MikroTik", "discovered-by": "mndp,lldp"}, **kw)
    neighbors = {
        "router": [nb("sfp-sfpplus1", "DC:2C:6E:00:07:31", "sfp-sfpplus1", identity="MikroTik"),
                   nb("sfp-sfpplus1", "F4:1E:57:00:08:41", "qsfp28-4-1", identity="MikroTik")],  # forwarded: not adjacent
        "sw:sw7": [nb("sfp-sfpplus1,br-core", "48:A9:8A:00:00:01", "sfp-sfpplus1", identity="MikroTik"),
                   nb("sfp-sfpplus3,br-core", "F4:1E:57:00:08:41", "qsfp28-4-1", identity="MikroTik"),
                   nb("ether23,br-core", "F4:1E:57:00:08:01", "ether1", identity="MikroTik")],
        "sw:sw8": [nb("qsfp28-4-1,br-core", "DC:2C:6E:00:07:33", "sfp-sfpplus3", identity="MikroTik"),
                   nb("ether1,br-core", "DC:2C:6E:00:07:23", "ether23", identity="MikroTik"),
                   nb("qsfp28-4-1,br-core", "48:A9:8A:00:00:01", "sfp-sfpplus1", identity="MikroTik"),  # forwarded
                   {"interface": "qsfp28-1-1,br-core", "mac-address": "00:50:56:AA:00:01", "identity": "esx-epyc1.lab",
                    "platform": "VMware ESXi", "system-description": "VMware ESXi 9.0", "interface-name": "vmnic0",
                    "discovered-by": "lldp", "address": "10.10.20.11"}]}
    return devices, neighbors


@test
def t_cabling_exact_ports():
    from mcc.cabling import build
    devices, neighbors = _cabling_net()
    out = build(devices, neighbors)
    cables = sorted((l["a"]["dev"], l["a"]["port"], l["b"]["dev"], l["b"]["port"]) for l in out["links"])
    eq(cables, [("router", "sfp-sfpplus1", "sw:sw7", "sfp-sfpplus1"),
                ("sw:sw7", "ether23", "sw:sw8", "ether1"),
                ("sw:sw7", "sfp-sfpplus3", "sw:sw8", "qsfp28-4-1")],
       "three cables: the data uplink, the management cable, the router's uplink; no router-to-CRS504 link")
    data = next(l for l in out["links"] if l["a"]["port"] == "sfp-sfpplus3")
    eq((data["evidence"], data["speed"], data["a"]["comment"], data["b"]["comment"]),
       ("both ends agree", "10G", "Uplink CRS504", "10GB Uplink CRS328"), "named from both ends, with the ports' own labels")
    mgmt = next(l for l in out["links"] if l["a"]["port"] == "ether23")
    eq(mgmt["speed"], "100M", "the management cable reads 100M")
    eq([(e["name"], e["ip"], e["attached"]) for e in out["endpoints"]],
       [("esx-epyc1.lab", "10.10.20.11", [{"dev": "sw:sw8", "port": "qsfp28-1-1", "remote_port": "vmnic0"}])],
       "an ESXi host is an endpoint on the port it announced itself on")
    eq(out["notes"], [], "every device gave a neighbor table")
    seen = {(l["a"]["dev"], l["a"]["port"]) for l in out["links"]} | {(l["b"]["dev"], l["b"]["port"]) for l in out["links"]}
    ok(("router", "ether7") not in seen, "a port nobody heard from has no link")


@test
def t_cabling_names_an_unnamed_nic_by_its_port_label():
    """A NIC's own LLDP agent sends no host name and a port text with slashes: the endpoint takes the label set on the
    switch port, keeps the NIC's text whole, and the text is not cut at the slash."""
    from mcc.cabling import build
    devices, neighbors = _cabling_net()
    devices[2]["ports"]["qsfp28-2-3"] = {"comment": "R740 - Link A", "speed": "25G", "running": True, "mtu": 9000}
    neighbors["sw:sw8"].append({"interface": "qsfp28-2-3,br-core", "mac-address": "EC:0D:9A:9E:A9:0E", "identity": "",
                                "platform": "", "interface-name": "ConnectX-4 Lx, 25G/10G/1G SFP", "discovered-by": "lldp"})
    ep = next(e for e in build(devices, neighbors)["endpoints"] if e["mac"] == "EC:0D:9A:9E:A9:0E")
    eq((ep["name"], ep["label"], ep["description"]), ("R740 - Link A", "R740 - Link A", "ConnectX-4 Lx, 25G/10G/1G SFP"),
       "called by the port's label, with the NIC model as its description")
    eq(ep["attached"][0]["remote_port"], "ConnectX-4 Lx, 25G/10G/1G SFP", "the port text is whole")
    devices[2]["ports"]["qsfp28-2-3"]["comment"] = ""
    ep = next(e for e in build(devices, neighbors)["endpoints"] if e["mac"] == "EC:0D:9A:9E:A9:0E")
    eq(ep["name"], "EC:0D:9A:9E:A9:0E", "with no label either, the MAC is all there is")


@test
def t_cabling_from_one_side_and_silent_devices():
    from mcc.cabling import build
    devices, neighbors = _cabling_net()
    neighbors["sw:sw8"] = []  # the CRS504's table can't be read
    out = build(devices, neighbors)
    cables = {(l["a"]["port"], l["b"]["port"]): l["evidence"] for l in out["links"]}
    eq(cables[("sfp-sfpplus3", "qsfp28-4-1")], "seen from CRS328 only", "one side is enough, and is said to be one side")
    ok(any("CRS504" in n for n in out["notes"]), "and the page says whose table is missing")
    ok(not any(l["a"]["dev"] == "router" and l["b"]["dev"] == "sw:sw8" for l in out["links"]),
       "the forwarded sighting is still not a cable")


@test
def t_cabling_hub_and_api():
    """The hub feeds the cabling from the live snapshots; the VLAN analysis uses its cables, and /api/cabling serves them."""
    with Env() as e:
        e.hub._poll_vlanconf(e.hub.ros, time.time())
        c = e.hub.cabling_view()
        eq([d["key"] for d in c["devices"]], ["router"], "the router (the demo's switches are SwOS and aren't read yet)")
        ok(any(p["name"] == "sfp-sfpplus1" and p["speed"] == "10G" for p in c["devices"][0]["ports"]), "its ports, with link speed")
        ok({x["name"] for x in c["endpoints"]} >= {"core-switch", "U6-Lite-Hall"}, "what announced itself to the router is an endpoint")
        pts = {(p["dev"], p["port"]): p for p in c["ports"]}
        eq((pts[("router", "ether2")]["endpoint"], sorted(d["name"] for d in pts[("router", "ether2")]["devices"])),
           ("ep:U6-Lite-Hall", ["laptop", "phone"]), "the Wi-Fi clients behind the access point, named and counted")
        ok(any(d["name"] == "printer" and d["vendor"] for d in pts[("router", "ether5")]["devices"]), "a printer on a port: its name and who made it")
        eq((pts[("router", "ether1")]["count"], pts[("router", "ether1")]["endpoint"]), (0, None), "a port with link and nothing heard is listed, empty")
        ok(all(x["vendor"] for x in c["endpoints"] if x["name"] == "U6-Lite-Hall"), "and an endpoint says who made it")
        eq(e.hub.vlan_analysis()["links_from"], "mac-table", "no cables between managed devices: the analysis falls back to the topology")
        httpd, _ = make_server(e.hub, "127.0.0.1", 0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            st, body, _ = _req(httpd.server_address[1], "GET", "/api/cabling")
            ok(st == 200 and body["devices"][0]["key"] == "router" and "links" in body, "GET /api/cabling")
        finally:
            httpd.shutdown()


@test
def t_vlans_hub_and_api():
    """The hub feeds the analysis from its live snapshots; /api/vlans serves it (read-only)."""
    with Env() as e:
        e.hub._poll_vlanconf(e.hub.ros, time.time())
        out = e.hub.vlan_analysis()
        eq([d["key"] for d in out["devices"]], ["router"], "just the router: no switches with a VLAN API in the demo")
        v = {x["id"]: x for x in out["vlans"]}
        eq((v[20]["subnets"], v[20]["status"]), (["192.168.20.0/24"], "ok"), "the IoT VLAN, from the router's tables")
        eq(v[20]["gateways"][0]["iface"], "vlan20-iot", "with its gateway")
        httpd, _ = make_server(e.hub, "127.0.0.1", 0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            st, body, _ = _req(httpd.server_address[1], "GET", "/api/vlans")
            eq((st, [x["id"] for x in body["vlans"]]), (200, [1, 20]),
               "GET /api/vlans: VLAN 1 (the LAN address on the bridge) and the IoT VLAN")
        finally:
            httpd.shutdown()


@test
def t_dns_cname_chain():
    class FakeRos:
        def get_list(self, path):
            return [{"name": "www.netflix.com", "type": "CNAME", "data": "e1.edge.example-cdn.net"},
                    {"name": "e1.edge.example-cdn.net", "type": "CNAME", "data": "d1.cloudfront.net"},
                    {"name": "d1.cloudfront.net.", "type": "A", "data": "203.0.113.50"},
                    {"name": "loop-a.example", "type": "CNAME", "data": "loop-b.example"},
                    {"name": "loop-b.example", "type": "CNAME", "data": "loop-a.example"},
                    {"name": "plain.example", "type": "A", "data": "203.0.113.51"}]
    with Env() as e:
        e.hub._poll_dns(FakeRos(), time.time())
        eq(e.hub.names_of("203.0.113.50"), ["www.netflix.com", "e1.edge.example-cdn.net", "d1.cloudfront.net"],
           "the name a device looked up comes first")
        eq(e.hub.name_of("203.0.113.50"), "d1.cloudfront.net", "the displayed name is unchanged")
        eq(e.hub.names_of("203.0.113.51"), ["plain.example"], "no chain: just the name")
        eq(classify_names(e.hub, "203.0.113.50"), "streaming", "a CDN edge address is seen as the service behind it")
        e.hub.dns_chains = {}
        eq(e.hub.names_of("203.0.113.50")[0], "www.netflix.com", "the chain is remembered when the cache entry expires")


def classify_names(hub, ip):
    from mcc import classify
    return classify.classify("TCP", 443, hub.names_of(ip))[0]


@test
def t_vpn_tunnel_view_and_alerts():
    from mcc.server import clean_settings
    with Env() as e:
        snap = wait_for(lambda: (lambda s: s if s["traffic"]["vpn"]["pairs"] and s["vpn"]["tunnels"] else None)(e.hub.snapshot()), 15)
        eq(e.hub.vpn_ifaces(), {sim.VPN_IF}, "a WireGuard interface is found as a VPN tunnel")
        eq(e.hub.wan_ifaces(), {"ether1"}, "the VPN's own default route (table vpn) doesn't make it a WAN")
        t = snap["vpn"]["tunnels"][0]
        eq((t["kind"], t["status"], t["endpoint"], t["addresses"]), ("WireGuard", "up", sim.VPN_SERVER, [sim.VPN_IP]), "tunnel status")
        tv = snap["traffic"]["vpn"]
        eq({h["ip"] for h in tv["hosts"]}, set(sim.VPN_HOSTS), "the policy-routed devices are on the VPN")
        ok(all(p["via"] == sim.VPN_IF and p["local"] in sim.VPN_HOSTS for p in tv["pairs"]), "only tunnel traffic is in the VPN view")
        ok(tv["in_bps"] > 0 and tv["known"], "with its rates")
        others = [p for p in snap["traffic"]["pairs"] if p["local"] not in sim.VPN_HOSTS and p["dir"] == "out"]
        ok(others and all(p["via"] == "ether1" for p in others), "everything else leaves by the WAN")
        # the tunnel drops: an alert; the laptop (no kill switch, must use the VPN) leaks out the WAN
        e.cfg.update({"vpn": {"required": ["192.168.88.21"]}})
        e.world.iface(sim.VPN_IF)["running"] = "false"
        down = wait_for(lambda: next((x for x in e.hub.detector.list() if x["rule"] == "vpn_down" and x["status"] == "open"), None), 20)
        ok(down and down["severity"] == "high" and sim.VPN_IF in down["title"], "tunnel down -> alert: {}".format(down and down["title"]))
        leak = wait_for(lambda: next((x for x in e.hub.detector.list() if x["rule"] == "vpn_leak" and x["key"] == "192.168.88.21:direct"), None), 20)
        ok(leak and leak["severity"] == "critical" and "ether1" in leak["title"], "a required device going out directly is a critical leak")
        ok(not any(x["key"] == "192.168.88.22:direct" for x in e.hub.detector.list()), "a device not on the list is not a leak")
        e.world.iface(sim.VPN_IF)["running"] = "true"
        ok(wait_for(lambda: e.hub.detector.threats[down["id"]]["status"] == "resolved", 20), "back up -> the alert resolves")
        # a silent WireGuard peer is reported stale
        with e.hub.lock:
            e.hub.vpn_peers = [{"interface": sim.VPN_IF, "endpoint": sim.VPN_SERVER, "handshake_s": 9999.0}]
            st = e.hub.vpn_status()["tunnels"][0]["status"]
        eq(st, "stale", "no handshake for minutes -> stale")
    eq(clean_settings({"vpn": {"interfaces": [" wg0 ", ""], "required": ["192.168.88.42", "192.168.88.42"]}}),
       {"vpn": {"interfaces": ["wg0"], "required": ["192.168.88.42"]}}, "VPN settings cleaned")
    try:
        clean_settings({"vpn": {"required": ["laptop"]}})
        ok(False, "a name is not an address")
    except Exception as ex:
        ok("not an IP address" in str(ex), str(ex))


@test
def t_blocklist():
    tmp = Path(tempfile.mkdtemp())
    try:
        p = tmp / "bl.txt"
        p.write_text("# comment\n1.2.3.4\n10.20.0.0/16 ; spamhaus\n2001:db8::/32\nnonsense\n", encoding="utf-8")
        b = Blocklist(p)
        ok(b.contains("1.2.3.4") and b.contains("10.20.99.1") and b.contains("2001:db8::5"), "matches")
        ok(not b.contains("10.21.0.1") and not b.contains("1.2.3.5"), "non-matches")
        eq(b.count, 3, "bad lines skipped")
        time.sleep(0.05)
        p.write_text("9.9.9.9\n", encoding="utf-8")
        os.utime(p, (time.time() + 5, time.time() + 5))
        ok(b.contains("9.9.9.9") and not b.contains("1.2.3.4"), "reloads when the file changes")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ============================================================================================
# router client + actions
# ============================================================================================
@test
def t_routeros_client():
    w = sim.World(script=False)
    srv = sim.serve(sim.make_router(w))
    try:
        port = srv.server_address[1]
        ros = RouterOS("127.0.0.1", "admin", "demo", "http", port)
        eq(ros.get("/system/identity")["name"], "core-router", "GET")
        added = ros.add("/ip/firewall/address-list", {"list": "x", "address": "1.2.3.4"})
        ok(added[".id"].startswith("*"), "PUT returns .id")
        eq(len(ros.get_list("/ip/firewall/address-list", {"list": "x"})), 1, "query filter")
        ros.remove("/ip/firewall/address-list", added[".id"])
        try:
            ros.remove("/ip/firewall/address-list", added[".id"])
            raise AssertionError("second delete should 404")
        except RouterOSError as e:
            eq(e.status, 404, "404 status")
        try:
            RouterOS("127.0.0.1", "admin", "nope", "http", port).get("/system/identity")
            raise AssertionError("bad password accepted")
        except RouterOSError as e:
            eq(e.status, 401, "401 status")
        try:
            RouterOS("127.0.0.1", "admin", "demo", "http", 1).get("/system/identity")
            raise AssertionError("unreachable router accepted")
        except RouterOSError as e:
            ok("cannot reach" in str(e), "clear unreachable error")
    finally:
        srv.shutdown()


@test
def t_actions_block_confirm_undo():
    with Env() as e:
        a = e.hub.actions.propose("block_ip", {"ip": "203.0.113.50", "timeout": "1h"}, "test")
        eq(a["status"], "pending", "proposal is pending")
        eq(len(e.world.tables["/ip/firewall/address-list"]), 0, "proposing changes nothing")
        methods = [c["method"] for c in a["changes"]]
        eq(methods, ["PUT", "PUT", "PUT"], "two one-time drop rules + the entry")
        ok(all(c["cli"].startswith("/ip firewall") for c in a["changes"]), "terminal equivalents")
        ok("(A" in a["changes"][-1]["body"]["comment"], "entry comment carries the action id")
        done = e.hub.actions.confirm(a["id"])
        eq(done["status"], "done", "confirmed")
        ok(e.world.blocked("203.0.113.50"), "the simulated router now drops it")
        try:
            e.hub.actions.confirm(a["id"])
            raise AssertionError("confirm twice")
        except ActionError:
            pass
        try:
            e.hub.actions.propose("block_ip", {"ip": "203.0.113.50"})
            raise AssertionError("double block")
        except ActionError as err:
            ok("already" in str(err), "already blocked")
        b = e.hub.actions.propose("block_ip", {"ip": "203.0.113.51", "timeout": "15m"})
        eq(len(b["changes"]), 1, "drop rules aren't proposed again")
        u = e.hub.actions.undo(a["id"])
        eq(u["status"], "undone", "undone")
        ok(not e.world.blocked("203.0.113.50"), "entry removed")
        ok(any(r.get("src-address-list") == "mcc-blocked" for r in e.world.tables["/ip/firewall/raw"]),
           "one-time drop rules stay after undo")
        e.hub.actions.dismiss(b["id"])
        eq(e.hub.actions.items[b["id"]]["status"], "dismissed", "dismissed")
        log = (e.dir / "actions.jsonl").read_text(encoding="utf-8").splitlines()
        events = [json.loads(x)["history"][-1]["event"] for x in log]
        for ev in ("proposed", "executed", "undone", "dismissed"):
            ok(ev in events, "audit log has {}".format(ev))


@test
def t_actions_guards():
    with Env() as e:
        e.cfg.update({"never_block": ["9.9.9.0/24"]})
        for ip, why in (("198.51.100.1", "gateway"), ("192.168.88.1", "router's own"), ("198.51.100.2", "router's own"),
                        ("127.0.0.1", "Refusing"), ("9.9.9.9", "never-block"), ("nonsense", "not an IP")):
            try:
                e.hub.actions.propose("block_ip", {"ip": ip})
                raise AssertionError("{} should be refused".format(ip))
            except ActionError as err:
                ok(why in str(err), "{} refused for the right reason: {}".format(ip, err))
        try:
            e.hub.actions.propose("quarantine_host", {"ip": "203.0.113.5"})
            raise AssertionError("quarantine of an Internet host")
        except ActionError as err:
            ok("isn't on your LAN" in str(err), "quarantine is LAN-only")
        try:
            e.hub.actions.propose("block_ip", {"ip": "1.2.3.4", "timeout": "3y"})
            raise AssertionError("bad timeout")
        except ActionError:
            pass
        wan = e.hub.actions.propose("disable_interface", {"name": "ether1"})
        ok(any("Internet uplink" in w for w in wan["warnings"]), "WAN warning")
        try:
            e.hub.actions.propose("disable_interface", {"name": "ether99"})
            raise AssertionError("unknown interface")
        except ActionError:
            pass


@test
def t_actions_interface_and_kill():
    with Env() as e:
        wait_for(lambda: any(c["_host"] == "192.168.88.30" for c in e.world.conns.values()), 5)
        a = e.hub.actions.propose("disable_interface", {"name": "ether3"})
        e.hub.actions.confirm(a["id"])
        ok(not e.world.iface_up("ether3"), "interface disabled")
        e.hub.actions.undo(a["id"])
        ok(e.world.iface_up("ether3"), "undo re-enables it")
        k = e.hub.actions.propose("kill_connections", {"ip": "192.168.88.20"})
        eq(k["undo"]["possible"], False, "kills can't be undone")
        n_before = sum(1 for c in e.world.conns.values() if c["_host"] == "192.168.88.20")
        ok(n_before > 0, "host had connections")
        r = e.hub.actions.confirm(k["id"])
        ok("dropped" in r["steps"][0]["result"], "reports how many were dropped")
        q = e.hub.actions.propose("quarantine_host", {"ip": "192.168.88.50", "timeout": "15m"})
        e.hub.actions.confirm(q["id"])
        ok(e.world.quarantined("192.168.88.50"), "quarantined")
        rm = e.hub.actions.propose("remove_entry", {"ip": "192.168.88.50", "list": "mcc-quarantine"})
        e.hub.actions.confirm(rm["id"])
        ok(not e.world.quarantined("192.168.88.50"), "released")
        e.hub.actions.undo(rm["id"])
        ok(e.world._listed("192.168.88.50", "mcc-quarantine"), "undoing a release puts it back")
        # pending proposals don't survive a restart
        p = e.hub.actions.propose("block_ip", {"ip": "203.0.113.99"})
        from mcc.actions import ActionEngine
        again = ActionEngine(e.hub, e.dir)
        eq(again.items[p["id"]]["status"], "expired", "pending -> expired after restart")


@test
def t_mitigation_marks_threats():
    with Env() as e:
        t = e.hub.detector.raise_threat("scan", "203.0.113.8", "high", "Port scan", "x", time.time(),
                                        subject="203.0.113.8", role="attacker")
        a = e.hub.actions.propose("block_ip", {"ip": "203.0.113.8"}, "scan", t["id"])
        e.hub.actions.confirm(a["id"])
        eq(e.hub.detector.threats[t["id"]]["status"], "mitigated", "threat marked mitigated")
        ok(a["id"] in e.hub.detector.threats[t["id"]]["mitigated_by"], "linked to the action")


# ============================================================================================
# setup plan
# ============================================================================================
@test
def t_setup_plan_apply_remove():
    with Env() as e:
        plan = e.hub.setup.plan()
        eq([i["id"] for i in plan["items"]], ["flows", "syslog", "logrules", "droprules", "lanfw", "lanhw"], "items")
        ok(all(i["status"] == "missing" for i in plan["items"][:4]), "fresh router: all missing")
        eq([i["status"] for i in plan["items"][4:]], ["optional", "optional"], "the LAN items are optional (they cost CPU)")
        ok(not e.world.flows_on(), "planning changes nothing")
        try:
            e.hub.setup.apply("nope", ["flows"])
            raise AssertionError("unknown plan accepted")
        except RouterOSError as err:
            ok("out of date" in str(err), "stale plan refused")
        res = e.hub.setup.apply(plan["id"], ["flows", "syslog"])
        ok(all(r["ok"] for r in res["results"]), "applied")
        ok(e.world.flows_on(), "flow export on")
        ok(not e.world.log_rules(), "unselected items untouched")
        try:
            e.hub.setup.apply(plan["id"], ["logrules"])
            raise AssertionError("plan reused")
        except RouterOSError:
            pass
        st = {i["id"]: i["status"] for i in e.hub.setup.plan()["items"]}
        eq((st["flows"], st["syslog"], st["logrules"]), ("installed", "installed", "missing"), "re-plan")
        # telemetry now actually arrives
        ok(wait_for(lambda: e.hub.flow_col.packets > 0, 12), "IPFIX received")
        e.world.log("system,error,critical", "login failure for user admin from 203.0.113.3 via ssh")
        ok(wait_for(lambda: e.hub.syslog_col.packets > 0, 5), "syslog received")
        rp = e.hub.setup.removal_plan()
        ok(rp["items"][0]["changes"], "removal has changes")
        e.hub.setup.apply(rp["id"], ["remove"])
        ok(not e.world.tables["/ip/traffic-flow/target"], "flow target removed")
        eq(e.world.single["/ip/traffic-flow"]["enabled"], "false", "traffic-flow restored to off")
        ok(not [r for r in e.world.tables["/system/logging"] if r.get("action") == "mcc"], "logging rules removed")


@test
def t_collector_rejects_strangers():
    with Env() as e:
        e.hub.router_host_ip = "10.99.99.99"  # pretend the router is elsewhere; 127.0.0.1 is now a stranger
        e.hub.router_addrs = set()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(b"<134>firewall,info fake", ("127.0.0.1", e.hub.syslog_col.port))
        ok(wait_for(lambda: e.hub.syslog_col.rejected.get("127.0.0.1"), 3), "stranger rejected and counted")
        eq(e.hub.syslog_col.packets, 0, "nothing accepted")
        e.cfg.update({"collectors": {"accept_from": ["127.0.0.1"]}})
        s.sendto(b"<134>firewall,info hello", ("127.0.0.1", e.hub.syslog_col.port))
        ok(wait_for(lambda: e.hub.syslog_col.packets == 1, 3), "accepted once allowed")
        s.sendto(b"\x00\x0a garbage", ("127.0.0.1", e.hub.flow_col.port))
        e.cfg.update({"collectors": {"accept_from": ["127.0.0.1"]}})
        ok(wait_for(lambda: e.hub.flow_col.errors == 1, 3), "malformed flow packet counted as an error")
        ok(e.hub.flow_col.is_alive(), "listener survives garbage")
        s.close()


# ============================================================================================
# end to end: hub + simulated incidents
# ============================================================================================
@test
def t_e2e_detect_and_block():
    with Env() as e:
        plan = e.hub.setup.plan()
        e.hub.setup.apply(plan["id"], [i["id"] for i in plan["items"]])
        snap = wait_for(lambda: (lambda s: s if s["traffic"]["hosts"] else None)(e.hub.snapshot()), 10)
        ok(snap, "traffic visible")
        eq(snap["traffic"]["source"], "conntrack", "live from the connection table")
        ok(snap["wan"]["names"] == ["ether1"], "WAN detected from the interface list")
        ok(snap["router"]["board"] == "RB5009UG+S+", "router resource")
        # stage a scan: the world logs it through the MCC-IN rule and exports SYN-only flows
        attacker = "192.0.2.201"
        for i in range(40):
            e.world.lock.acquire()
            try:
                e.world._fwlog("input", attacker, 40000 + i, sim.WAN_IP, 1000 + i)
                e.world._flow(attacker, sim.WAN_IP, 40000 + i, 1000 + i, 6, 0x02, 44, 1)
            finally:
                e.world.lock.release()
        t = wait_for(lambda: next((x for x in e.hub.detector.list() if x["rule"] == "scan" and x["subject"] == attacker), None), 10)
        ok(t, "scan detected from live telemetry")
        a = e.hub.actions.propose(t["proposals"][0]["kind"], t["proposals"][0]["params"], t["title"], t["id"])
        e.hub.actions.confirm(a["id"])
        ok(e.world.blocked(attacker), "attacker blocked on the router")
        ok(wait_for(lambda: attacker in e.hub.blocked, 20), "hub sees the block")
        n = e.hub.detector.threats[t["id"]]["count"]
        e.world.lock.acquire()
        try:
            for i in range(20):
                if not e.world.blocked(attacker):
                    e.world._fwlog("input", attacker, 41000 + i, sim.WAN_IP, 2000 + i)
        finally:
            e.world.lock.release()
        time.sleep(1.0)
        eq(e.hub.detector.threats[t["id"]]["status"], "mitigated", "threat stays mitigated")
        eq(e.hub.detector.threats[t["id"]]["count"], n, "no new hits after the block")
        # late flow records inside the grace window don't reopen it; real traffic after it does
        e.hub.detector.on_fw({"src": attacker, "dst": sim.WAN_IP, "dport": 9999, "proto": "TCP"})
        eq(e.hub.detector.threats[t["id"]]["status"], "mitigated", "late evidence ignored")
        e.hub.detector.threats[t["id"]]["mitigated_at"] -= 600
        for i in range(20):
            e.hub.detector.on_fw({"src": attacker, "dst": sim.WAN_IP, "dport": 5000 + i, "proto": "TCP"})
        eq(e.hub.detector.threats[t["id"]]["status"], "open", "a real recurrence reopens it")
        eq(e.hub.detector.threats[t["id"]]["reopened"], 1, "and says it came back")


@test
def t_e2e_scripted_incidents():
    """The demo's incident script, sped up: the conntrack/log-based rules fire with no setup at all."""
    with Env(script=True, speed=12) as e:
        want = {"bruteforce", "login", "worm", "blocklist", "new_device", "link_down", "watchport", "vpn_leak"}
        got = wait_for(lambda: (lambda r: r if want <= r else None)({t["rule"] for t in e.hub.detector.list()}), 40, 0.5)
        ok(got, "scripted incidents detected: {}".format(sorted({t["rule"] for t in e.hub.detector.list()})))


@test
def t_switch_polling():
    with Env() as e:
        sid = e.hub.connect_switch("127.0.0.1:{}".format(e.switch.server_address[1]), "admin", "")["id"]
        ok(wait_for(lambda: any(p.get("rx_bps") for p in e.hub.switches[sid].ports), 15), "switch port rates computed")
        e.world.sw_link[2] = False
        ok(wait_for(lambda: any(t["rule"] == "link_down" and "sfp2" in t["title"] for t in e.hub.detector.list()), 15),
           "switch port link loss detected")


@test
def t_switch_os_detection():
    """CRS switches run RouterOS or SwOS. Auto-detect must pick the right reader, and a switch that
    serves no SwOS files must be an error, not 'connected' with no ports (the reported bug)."""
    from mcc.rosswitch import detect_os
    with Env() as e:
        sw_world = sim.World(seed=9, script=False).start()
        ros_switch = sim.serve(sim.make_router(sw_world))  # a "switch" running RouterOS
        try:
            ros_host = "127.0.0.1:{}".format(ros_switch.server_address[1])
            swos_host = "127.0.0.1:{}".format(e.switch.server_address[1])
            eq(detect_os(ros_host), "routeros", "RouterOS answers REST with a JSON 401")
            eq(detect_os(swos_host), "swos", "SwOS asks for digest auth")
            eq(detect_os("127.0.0.1:1"), "unknown", "nothing listening")
            res = e.hub.connect_switch(ros_host, "admin", "demo")
            eq(res["kind"], "routeros", "auto-detected RouterOS")
            link = e.hub.switches[res["id"]]
            eq(link.status["kind"], "routeros", "status says RouterOS")
            names = [p["name"] for p in link.ports]
            eq(names, ["ether1", "ether2", "ether3", "ether4", "ether5", "sfp-sfpplus1"], "physical ports only, no bridge")
            sfp = link.ports[-1]
            eq((sfp["link"], sfp["speed"]), (True, "10G"), "link and rate from ethernet/monitor")
            ok(wait_for(lambda: any(p.get("rx_bps") for p in link.ports), 15), "port rates computed from counters")
            ok("RouterOS" in link.sys["version"], "model/version from the switch")
            ok(link.sys["mac"] and isinstance(link.client.topology()["hosts"], list), "its MACs and bridge host table, for the map")
            probe = e.hub.switch_probe(res["id"])
            ok(probe["os"] == "routeros" and isinstance(probe["/interface"], list), "probe shows the raw REST data")
            try:
                e.hub.connect_switch(ros_host, "admin", "wrong")
                raise AssertionError("bad switch password accepted")
            except SwOSError as err:
                ok("RouterOS" in str(err) and "refused" in str(err), "clear auth error: {}".format(err))
            try:
                e.hub.connect_switch(ros_host, "admin", "demo", kind="swos")
                raise AssertionError("forced SwOS on a RouterOS switch accepted")
            except SwOSError as err:
                ok("link.b" in str(err) and "RouterOS" in str(err), "missing SwOS files explained: {}".format(err))
            try:
                e.hub.connect_switch("127.0.0.1:1", "admin", "")
                raise AssertionError("unreachable switch accepted")
            except SwOSError as err:
                ok("couldn't reach" in str(err), "unreachable explained")
            eq(e.hub.connect_switch(swos_host, "admin", "")["kind"], "swos", "SwOS still works")
            eq(len(e.cfg.get("switches")), 2, "failed connections saved nothing; the two that worked are both kept")
        finally:
            ros_switch.shutdown()
            sw_world.stop()


# ============================================================================================
# device identification
# ============================================================================================
@test
def t_oui_registry():
    """The bundled IEEE snapshot: longest prefix wins (MA-S > MA-M > MA-L), private MACs have no vendor,
    and a refresh is built from the IEEE CSVs and installed over the bundled copy."""
    tmp = Path(tempfile.mkdtemp(prefix="mcc-oui-"))
    try:
        v = MacVendors(tmp)
        ok(v.info()["entries"] > 30000 and v.info()["origin"] == "bundled", "bundled snapshot loads ({})".format(v.info()))
        eq(v.lookup("3c-22-fb-00-00-21")["vendor"], "Apple", "MA-L, dashes")
        eq(v.lookup("3c22.fb00.0021")["vendor"], "Apple", "Cisco-style dots")
        eq(v.lookup("DA:12:34:56:78:9A"), {"random": True}, "locally administered = private, no vendor")
        ok(is_random("02:42:ac:11:00:02") and not is_random("00:11:32:00:00:01"), "the local bit")
        eq(v.lookup("nonsense"), {}, "not a MAC")
        eq(short_name("HUAWEI TECHNOLOGIES CO.,LTD"), "Huawei Technologies", "legal suffixes trimmed")
        eq(short_name("Apple, Inc."), "Apple", "Apple, Inc.")

        def csv_of(reg, rows):
            return ("Registry,Assignment,Organization Name,Organization Address\r\n" + "".join(
                '{},{},"{}",somewhere\r\n'.format(reg, a, n) for a, n in rows)).encode()

        big = [("{:06X}".format(i), "Vendor {} Inc.".format(i)) for i in range(12000)]
        fake = {"https://standards-oui.ieee.org/oui/oui.csv": csv_of("MA-L", big + [("70B3D5", "IEEE Registration Authority")]),
                "https://standards-oui.ieee.org/oui28/mam.csv": csv_of("MA-M", [("70B3D51", "Mid Block Ltd")]),
                "https://standards-oui.ieee.org/oui36/oui36.csv": csv_of("MA-S", [("70B3D5123", "Small Block GmbH")])}
        blob, n = oui_build(lambda url: fake[url], today="2026-01-02")
        eq(n, 12002, "entries (the subdivided MA-L block left out)")
        (tmp / "oui").mkdir()
        (tmp / "oui" / "oui.tsv.gz").write_bytes(blob)
        v.load()
        eq((v.info()["origin"], v.info()["built"]), ("downloaded", "2026-01-02"), "a refreshed copy wins")
        eq(v.lookup("70:B3:D5:12:3F:FF")["vendor"], "Small Block", "MA-S (36-bit) prefix")
        eq(v.lookup("70:B3:D5:12:3F:FF")["prefix"], "70:B3:D5:12:3/36", "shown as a 36-bit prefix")
        eq(v.lookup("70:B3:D5:1F:00:00")["vendor"], "Mid Block", "MA-M (28-bit) prefix")
        eq(v.lookup("70:B3:D5:FF:00:00"), {}, "the rest of a subdivided block is unknown")
        eq(v.lookup("00:00:2A:00:00:01")["vendor"], "Vendor 42", "MA-L")
        (tmp / "oui" / "oui.tsv.gz").write_bytes(b"garbage")
        v.load()
        eq(v.info()["origin"], "bundled", "an unreadable refresh falls back to the bundled copy")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_identify_guesses():
    v = MacVendors(Path(tempfile.gettempdir()) / "mcc-none")

    def guess(mac, hostname="", hints=(), class_id="", nb=None, name=""):
        return identify({"mac": mac, "hostname": hostname, "name": name or hostname, "class_id": class_id},
                        v.lookup(mac), hints, nb)

    cases = [
        (guess("3C:22:FB:00:00:22", "Janes-iPhone"), "Apple iPhone", "phone", "iOS", "high"),
        (guess("00:1B:A9:00:00:60", "BRW001BA9000060"), "Brother printer", "printer", "", "high"),
        (guess("00:11:32:00:00:10", "nas"), "Synology NAS", "nas", "", "high"),
        (guess("18:C0:4D:00:00:40", "gaming-pc", class_id="MSFT 5.0"), "Gigabyte computer", "computer", "Windows", "high"),
        (guess("AC:DE:48:00:11:22", "DESKTOP-4F1K2LQ"), "Windows computer", "computer", "Windows", "high"),
        (guess("12:34:56:78:9A:BC", "Galaxy-S24", class_id="android-dhcp-14"), "Samsung Galaxy phone", "phone",
         "Android 14", "high"),
        (guess("3C:61:05:3A:1F:2C", "ESP_3A1F2C", [("name:tuya", "a2.tuyaus.com")]), "Espressif ESP32/ESP8266 module",
         "smarthome", "", "high"),
        (guess("DC:A6:32:00:00:70", "homelab", [("serve-wan:22", "tcp/22")],
               "dhcpcd-9.4.1:Linux-6.1.21-v8+:aarch64:BCM2835"), "Raspberry Pi", "computer", "Linux", "high"),
        (guess("52:54:00:12:34:56", "docker01"), "QEMU / KVM VM", "vm", "", "medium"),
        (guess("00:0E:58:00:00:01", "Sonos-Kitchen"), "Sonos smart speaker", "speaker", "", "high"),
        (guess("48:A9:8A:AA:00:01", nb={"identity": "crs309", "platform": "MikroTik", "board": "CRS309-1G-8S+",
                                        "version": "2.17", "discovered-by": "mndp"}),
         "MikroTik CRS309-1G-8S+", "network", "SwOS 2.17", "high"),
        (guess("00:04:20:00:00:01", nb={"identity": "SEP001122", "platform": "Cisco IP Phone 8841",
                                        "system-caps": "bridge,telephone", "discovered-by": "cdp"}),
         "Cisco IP Phone 8841", "voip", "", "high"),
        (guess("DA:A1:19:00:00:01"), "Phone (private address)", "phone", "", "low"),
        (guess("DA:A1:19:00:00:01", hints=[("name:captive.apple.com", "captive.apple.com"),
                                           ("name:push.apple.com", "courier.push.apple.com")]),
         "Apple iPhone", "phone", "iOS", "low"),
        (identify({"mac": "0C:00:00:00:00:01"}, {}), "Unknown device", "", "", "none"),  # not in the registry
    ]
    for got, label, kind, os_, conf in cases:
        eq((got["label"], got["kind"], got["os"], got["confidence"]), (label, kind, os_, conf), "guess")
    r = cases[0][0]
    ok(r["clues"] and r["clues"][0]["w"] >= r["clues"][-1]["w"], "clues come strongest first")
    ok(any("Apple" in c["text"] for c in r["clues"]), "every guess says why: {}".format(r["clues"]))
    lab = guess("00:1B:A9:00:00:61", "", name="office printer")
    eq(lab["kind"], "printer", "the name you gave it on the router counts too")
    eq(brand_of("Hangzhou Hikvision Digital Technology"), "Hikvision", "brands tidied")
    eq(brand_of("Wyze Labs"), "Wyze", "generic words trimmed")


@test
def t_identity_alternatives_and_override():
    from mcc.overrides import Overrides
    v = MacVendors(Path(tempfile.gettempdir()) / "mcc-none")
    mac = "3C:22:FB:00:00:22"
    auto = identify({"mac": mac, "hostname": "Janes-iPhone", "name": "Janes-iPhone"}, v.lookup(mac), ())
    eq(auto["kind"], "phone", "MCC's guess")
    alts = auto["alternatives"]
    ok(alts and all(a["confidence"] in ("high", "medium", "low") and a["kind"] != "phone" for a in alts),
       "other candidates, each with a confidence: {}".format(alts))
    ok(alts[0]["score"] >= alts[-1]["score"], "most likely candidate first")
    ok(auto["overridden"] is False, "an untouched guess says so")
    tablet = apply_override(auto, {"kind": "tablet"})
    eq((tablet["kind"], tablet["confidence"], tablet["overridden"]), ("tablet", "high", True), "your answer wins")
    eq(tablet["label"], "Apple iPad", "named like a guess would be")
    eq(tablet["auto"]["label"], "Apple iPhone", "MCC's own guess is kept")
    ok(any(a.get("auto") and a["kind"] == "phone" for a in tablet["alternatives"]), "and offered as a way back")
    eq(tablet["clues"][0]["source"], "you", "the first clue is yours")
    eq(apply_override(auto, {"kind": "printer", "label": "Study printer"})["label"], "Study printer", "your own name")
    eq(apply_override(auto, {"kind": "nonsense"}), auto, "an unknown kind is ignored")
    tmp = Path(tempfile.mkdtemp(prefix="mcc-ov-"))
    try:
        o = Overrides(tmp)
        o.set(mac, "tablet", brand="Apple")
        eq(Overrides(tmp).get(mac.lower())["kind"], "tablet", "kept across restarts, found by MAC in any case")
        try:
            o.set(mac, "toaster")
            raise AssertionError("an unknown kind should fail")
        except ValueError:
            pass
        ok(o.clear(mac) and Overrides(tmp).get(mac) is None, "reset forgets it")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    with Env() as e:
        dev = wait_for(lambda: next((d for d in e.hub.devices.values() if d.get("identity", {}).get("kind") == "printer"), None), 15)
        m = dev["mac"]
        r = e.hub.set_identity(m, "camera")
        eq((r["identity"]["kind"], r["identity"]["overridden"]), ("camera", True), "applies at once")
        eq(e.hub.devices[m]["identity"]["kind"], "camera", "and to the live device list")
        time.sleep(0.2)
        wait_for(lambda: e.hub.devices[m]["identity"]["kind"] == "camera", 20)
        r = e.hub.set_identity(m, reset=True)
        eq((r["identity"]["kind"], r["identity"]["overridden"]), ("printer", False), "reset restores MCC's guess")


@test
def t_fingerprints_remember_traffic():
    tmp = Path(tempfile.mkdtemp(prefix="mcc-fp-"))
    try:
        fp = Fingerprints(tmp)
        names = {"17.253.144.11": "captive.apple.com", "1.2.3.4": "example.com"}
        mac_of = {"192.168.88.22": "AA:BB:CC:00:00:22", "192.168.88.60": "AA:BB:CC:00:00:60"}
        fp.observe(mac_of, [
            {"local": "192.168.88.22", "remote": "17.253.144.11", "dir": "out", "proto": "TCP", "port": 80},
            {"local": "192.168.88.22", "remote": "1.2.3.4", "dir": "out", "proto": "TCP", "port": 443},
            {"local": "192.168.88.22", "remote": "17.57.146.20", "dir": "out", "proto": "TCP", "port": 5223},
            {"local": "192.168.88.20", "remote": "192.168.88.60", "dir": "lan", "proto": "TCP", "port": 9100},
            {"local": "192.168.88.99", "remote": "17.253.144.11", "dir": "out", "proto": "TCP", "port": 80},
        ], lambda ip: names.get(ip, ""), time.time())
        eq(sorted(k for k, _ in fp.hints("aa:bb:cc:00:00:22")), ["name:captive.apple.com", "port:TCP/5223"],
           "a revealing name and port are remembered; an ordinary one isn't")
        eq([k for k, _ in fp.hints("AA:BB:CC:00:00:60")], ["serve:9100"], "a host others print to")
        fp._saved_at = 0
        fp.save()
        again = Fingerprints(tmp)
        eq(len(again.hints("AA:BB:CC:00:00:22")), 2, "kept across restarts (data/fingerprints.json)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_devices_identified_live():
    """Against the simulator: every device gets a guess from its MAC, name, DHCP class, neighbor discovery
    and traffic; tables the router doesn't have are left alone; a new device's alert says what it is."""
    with Env() as e:
        ok(wait_for(lambda: len(e.hub.devices) >= 11, 15), "devices listed, incl. the ones found by neighbor discovery")
        devs = lambda: {d["ip"]: d["identity"] for d in e.hub.devices_view()}  # noqa: E731
        eq(devs()["192.168.88.60"]["label"], "Brother printer", "printer")
        eq(devs()["192.168.88.2"]["label"], "MikroTik CRS309-1G-8S+", "switch, from MNDP")
        eq(devs()["192.168.88.3"]["label"], "Ubiquiti U6-Lite", "access point, from LLDP")
        eq(devs()["192.168.88.20"]["os"], "Windows", "DHCP vendor class")
        ok(wait_for(lambda: (e.hub.refresh_soon("devices"), devs()["192.168.88.22"]["label"] == "Apple iPhone")[1], 15),
           "the phone's traffic (Apple push, captive check) adds to its vendor and name")
        ok(all(p in e.hub._table_off for p in hub_mod.WIFI_TABLES), "Wi-Fi tables this router lacks: backed off")
        for _ in range(3):  # three newcomers: an ESP32 smart plug, a Galaxy, and an iPhone with a private MAC
            e.world._start_new_device({})
        threat_of = lambda mac: e.hub.detector.threats.get(e.hub.detector.by_key.get(("new_device", mac), ""))  # noqa: E731
        macs = [h[1] for h in e.world.extra_hosts]
        ok(wait_for(lambda: (e.hub.refresh_soon("devices"), all(threat_of(m) for m in macs))[1], 15),
           "each newcomer raises New device")
        ok("Espressif" in threat_of(macs[0])["title"], "the ESP32: {}".format(threat_of(macs[0])["title"]))
        ok("Samsung Galaxy phone" in threat_of(macs[1])["title"], "the Galaxy: {}".format(threat_of(macs[1])["title"]))
        t = threat_of(macs[2])
        ok("private (randomized) MAC" in t["summary"], "the alert says its MAC is private: {}".format(t["summary"]))
        ok(wait_for(lambda: (e.hub.refresh_soon("devices"), t.get("identity", {}).get("label") == "Apple iPhone")[1], 20),
           "as its traffic arrives the alert's guess sharpens ({})".format(t.get("identity", {}).get("label")))
        ok("Apple iPhone" in t["title"] and any("now identified as" in x["text"] for x in t["evidence"]),
           "title and evidence follow: {}".format(t["title"]))
        httpd, _ = make_server(e.hub, "127.0.0.1", 0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = httpd.server_address[1]
        try:
            st, body, _ = _req(port, "GET", "/api/identify?mac=00-1b-a9-00-00-60")
            eq((st, body["vendor"]["vendor"], body["identity"]["label"]), (200, "Brother industries", "Brother printer"),
               "look up a MAC on the network")
            st, body, _ = _req(port, "GET", "/api/identify?mac=00:0E:58:01:02:03")
            eq((st, body["device"], body["identity"]["kind"]), (200, None, "speaker"), "or one that isn't")
            st, _, _ = _req(port, "GET", "/api/identify?mac=12:34")
            eq(st, 400, "half a MAC -> 400")
            st, body, _ = _req(port, "GET", "/api/oui")
            ok(st == 200 and body["entries"] > 30000, "registry status")
            st, _, _ = _req(port, "POST", "/api/oui/download", {}, {"X-MCC": "1"})
            eq(st, 400, "the IEEE download needs confirm (MCC never calls out on its own)")
        finally:
            httpd.shutdown()
            httpd.server_close()


# ============================================================================================
# LAN: device to device
# ============================================================================================
@test
def t_lan_view_model():
    """Conversations between LAN devices: client (opened it) -> server; routed between networks or not; the
    router's own traffic left out; LAN flow records oriented by the service port whichever way they ran."""
    eq(classify_lan("TCP", 445), ("cloud", "LAN · SMB file sharing"), "SMB")
    eq(classify_lan("TCP", 8009)[0], "streaming", "Cast")
    eq(classify_lan("TCP", 1883)[0], "iot", "MQTT")
    eq(classify_lan("TCP", 22)[0], "remote", "falls back to the Internet port table")
    eq(classify_lan("TCP", 40001), ("other", "LAN"), "unknown")
    names = {"192.168.88.10": "nas", "192.168.88.21": "laptop"}
    tm = TrafficModel(lambda: [ipaddress.ip_network("192.168.88.0/24"), ipaddress.ip_network("192.168.20.0/24")],
                      lambda: {"192.168.88.1", "192.168.20.1"}, lambda ip: names.get(ip, ""))
    tm.segment_of = lambda ip: "vlan20" if ip.startswith("192.168.20.") else "bridge"
    tm.ingest_conns([
        {".id": "*1", "src-address": "192.168.88.21:50000", "dst-address": "192.168.88.10:445",
         "reply-src-address": "192.168.88.10:445", "reply-dst-address": "192.168.88.21:50000", "protocol": "tcp",
         "orig-rate": "8000000", "repl-rate": "1000000"},
        {".id": "*2", "src-address": "192.168.20.11:40000", "dst-address": "192.168.88.70:1883",
         "reply-src-address": "192.168.88.70:1883", "reply-dst-address": "192.168.20.11:40000", "protocol": "tcp",
         "orig-rate": "4000", "repl-rate": "3000"},
        {".id": "*3", "src-address": "192.168.88.21:5353", "dst-address": "192.168.88.1:53",
         "reply-src-address": "192.168.88.1:53", "reply-dst-address": "192.168.88.21:5353", "protocol": "udp",
         "orig-rate": "1000", "repl-rate": "1000"},
        {".id": "*4", "src-address": "192.168.88.21:50001", "dst-address": "142.250.72.46:443",
         "reply-src-address": "142.250.72.46:443", "reply-dst-address": "198.51.100.2:50001", "protocol": "tcp",
         "orig-rate": "1000", "repl-rate": "5000"},
    ], 100.0)
    lan = tm.snapshot(100.0)["lan"]
    eq(len(lan["pairs"]), 2, "two device-to-device conversations (DNS to the router and the Internet left out)")
    smb = next(p for p in lan["pairs"] if p["port"] == 445)
    eq((smb["client"], smb["server"], smb["service"], smb["up"], smb["down"], smb["routed"]),
       ("192.168.88.21", "192.168.88.10", "SMB 445", 8e6, 1e6, False), "laptop -> NAS, same network")
    mqtt = next(p for p in lan["pairs"] if p["port"] == 1883)
    eq((mqtt["routed"], mqtt["segments"]), (True, ["vlan20", "bridge"]), "IoT VLAN -> main network is routed")
    eq((lan["to_servers_bps"], lan["routed_bps"]), (8e6 + 4000, 7000.0), "totals")
    roles = {d["ip"]: d["role"] for d in lan["devices"]}
    eq((roles["192.168.88.10"], roles["192.168.88.21"]), ("server", "client"), "roles")
    nas = next(d for d in lan["devices"] if d["ip"] == "192.168.88.10")
    eq((nas["sent"], nas["received"], nas["serves"]), (1e6, 8e6, ["SMB 445"]), "the server's side")
    eq([v["label"] for v in lan["services"]], ["SMB 445", "MQTT 1883"], "services, busiest first")
    # flow records: the reply direction (server -> client) must not look like a second conversation
    f_req = {"src": "192.168.88.21", "dst": "192.168.88.10", "sport": 50000, "dport": 445}
    f_rep = {"src": "192.168.88.10", "dst": "192.168.88.21", "sport": 445, "dport": 50000}
    eq(lan_flow_ends(f_req), ("192.168.88.21", "192.168.88.10", 445, True), "request")
    eq(lan_flow_ends(f_rep), ("192.168.88.21", "192.168.88.10", 445, False), "reply: same conversation, other way")


@test
def t_lan_visibility_live():
    """Against the simulator (an RB5009 with switch-chip offload): routed traffic is seen at once; same-network
    traffic only once the bridge sends it through the firewall AND the switch chip stops forwarding it itself;
    never what stays inside the CRS309. Removal puts the router back."""
    with Env() as e:
        lan = lambda: (e.hub.refresh_soon("conns"), e.hub.snapshot()["lan"])[1]  # noqa: E731
        ok(wait_for(lambda: any(p["routed"] and p["port"] == 1883 for p in lan()["pairs"]), 15),
           "IoT VLAN -> Home Assistant (routed) visible from the start")
        ok(not any(not p["routed"] for p in lan()["pairs"]), "nothing within one network yet")
        vis = lan()["visibility"]
        eq((vis["bridge_firewall"], vis["offloaded"]), (False, ["ether2", "ether3", "ether4", "ether5", "sfp-sfpplus1"]),
           "MCC reads the bridge settings")
        eq([s["iface"] for s in vis["segments"]], ["bridge", "vlan20-iot"], "and the networks")
        port = next(p for p in lan()["ports"] if p["name"] == "sfp-sfpplus1")
        ok(port["device_count"] >= 3 and port["hw"], "per-port: devices behind it, forwarded by the switch chip")
        ok(wait_for(lambda: (lambda pt: pt["seen_pct"] is not None and pt["seen_pct"] < 80)(
            next(p for p in lan()["ports"] if p["name"] == "sfp-sfpplus1")), 10),
           "much of the NAS port's traffic can't be put to a conversation")
        plan = e.hub.setup.plan()
        lanfw = next(i for i in plan["items"] if i["id"] == "lanfw")
        eq([c["cli"] for c in lanfw["changes"]], ["/interface bridge settings set use-ip-firewall=yes"], "the exact command")
        ok("forward-chain" in lanfw["detail"] and "CPU" in lanfw["detail"], "and what it costs")
        e.hub.setup.apply(plan["id"], ["lanfw"])
        eq(e.world.single["/interface/bridge/settings"]["use-ip-firewall"], "true", "applied")
        time.sleep(5)
        ok(not any(not p["routed"] for p in lan()["pairs"]), "still nothing: the switch chip forwards it in hardware")
        plan = e.hub.setup.plan()
        eq(next(i for i in plan["items"] if i["id"] == "lanfw")["status"], "installed", "re-plan")
        e.hub.setup.apply(plan["id"], ["lanhw"])
        ok(wait_for(lambda: any(p["service"] == "Plex 32400" and not p["routed"] for p in lan()["pairs"]), 15),
           "now same-network conversations show (TV -> NAS Plex)")
        pairs = lan()["pairs"]
        ok(any(p["client"] == "192.168.88.21" and p["server"] == "192.168.88.10" and p["port"] == 445 for p in pairs),
           "laptop -> NAS SMB")
        ok(not any(p["client"] == "192.168.88.20" and p["server"] == "192.168.88.10" for p in pairs),
           "but never what stays inside the CRS309 (workstation -> NAS)")
        ok(wait_for(lambda: e.hub.fingerprints.hints("00:11:32:10:00:10") and any(
            k == "serve:445" for k, _ in e.hub.fingerprints.hints("00:11:32:10:00:10")), 10),
           "LAN conversations feed device identification (the NAS serves SMB)")
        rp = e.hub.setup.removal_plan()
        clis = [c["cli"] for c in rp["items"][0]["changes"]]
        ok("/interface bridge settings set use-ip-firewall=no" in clis and
           "/interface bridge port set [find interface=ether2] hw=yes" in clis, "removal puts both back: {}".format(clis))
        e.hub.setup.apply(rp["id"], ["remove"])
        eq(e.world.single["/interface/bridge/settings"]["use-ip-firewall"], "false", "bridge firewall off again")
        ok(all(e.world.hw_offloaded(n) for n in ("ether2", "ether3", "ether4", "ether5", "sfp-sfpplus1")), "offload back on")
        full = e.hub.full_state()
        ok(full["history"]["lan"], "LAN throughput history for the chart")


# ============================================================================================
# several switches, and the topology
# ============================================================================================
@test
def t_switch_config_migrates():
    """Before several switches there was one "switch" entry: it becomes the first of "switches"."""
    d = Path(tempfile.mkdtemp(prefix="mcc-cfg-"))
    try:
        (d / "config.json").write_text(json.dumps({"switch": {"host": "192.168.88.2", "user": "admin", "kind": "swos",
                                                              "fields": {"link": "lnk"}}}), encoding="utf-8")
        cfg = Config(d)
        sw = cfg.get("switches")
        eq((len(sw), sw[0]["id"], sw[0]["host"], sw[0]["kind"], sw[0]["fields"]), (1, "sw1", "192.168.88.2", "swos",
                                                                                 {"link": "lnk"}), "migrated")
        ok("switch" not in cfg.data, "the old key is gone")
        eq(sw[0]["uplink"], {"parent": "", "port": "", "local_port": ""}, "defaults filled in")
    finally:
        shutil.rmtree(d, ignore_errors=True)


@test
def t_topology_build():
    """The tree from neighbor discovery, the bridge host table and the switches' MAC tables; guesses marked;
    a switch's uplink set by hand wins."""
    from mcc.topology import build
    ifaces = [{"name": "ether1", "type": "ether", "running": True, "rx_bps": 5e6, "tx_bps": 1e6, "mac": "48:A9:8A:00:00:01", "wan": True},
              {"name": "ether2", "type": "ether", "running": True, "rx_bps": 1e6, "tx_bps": 2e6, "mac": "48:A9:8A:00:00:02"},
              {"name": "ether5", "type": "ether", "running": True, "rx_bps": 1e5, "tx_bps": 1e5, "mac": "48:A9:8A:00:00:05"},
              {"name": "sfp1", "type": "ether", "running": False, "rx_bps": 0, "tx_bps": 0, "mac": "48:A9:8A:00:00:06"}]
    dev = lambda ip, mac, port, name="": {"ip": ip, "mac": mac, "port": port, "name": name}  # noqa: E731
    devices = [dev("10.0.0.2", "AA:00:00:00:00:02", "sfp1"),  # the core switch's own address
               dev("10.0.0.10", "AA:00:00:00:00:10", "sfp1", "nas"), dev("10.0.0.20", "AA:00:00:00:00:20", "sfp1", "pc"),
               dev("10.0.0.30", "AA:00:00:00:00:30", "ether2", "laptop"), dev("10.0.0.3", "AA:00:00:00:00:03", "ether2"),
               dev("10.0.0.50", "AA:00:00:00:00:50", "ether5", "cam"), dev("10.0.0.51", "AA:00:00:00:00:51", "ether5", "plug")]
    neighbors = [{"interface": "sfp1,bridge", "mac-address": "AA:00:00:00:00:02", "identity": "core", "platform": "MikroTik",
                  "interface-name": "sfp1", "address": "10.0.0.2"},
                 {"interface": "ether2", "mac-address": "AA:00:00:00:00:03", "identity": "ap-hall",
                  "system-caps-enabled": "bridge,wlan-ap", "address": "10.0.0.3"}]
    port = lambda n, link=True: {"name": n, "n": 1, "link": link, "speed": "10G", "rx_bps": 1e6, "tx_bps": 3e6}  # noqa: E731
    core = {"id": "sw1", "label": "core", "host": "10.0.0.2", "state": "ok", "sys": {"mac": "AA:00:00:00:00:02"},
            "ports": [port("sfp1"), port("sfp2"), port("sfp5", link=False)],
            "topo": {"table": True, "hosts": [("48:A9:8A:00:00:06", "sfp1"), ("AA:00:00:00:00:10", "sfp2"),
                                              ("AA:00:00:00:00:61", "sfp5"), ("AA:00:00:00:00:20", "sfp5")]}, "uplink": {}}
    office = {"id": "sw2", "label": "office", "host": "10.0.0.4", "state": "ok", "sys": {"mac": "AA:00:00:00:00:61"},
              "ports": [port("Port1"), port("SFP1")],
              "topo": {"table": True, "hosts": [("48:A9:8A:00:00:06", "SFP1"), ("AA:00:00:00:00:20", "Port1")]}, "uplink": {}}
    t = build({"identity": "gw", "board": "RB5009", "version": "7.16 (stable)"}, ifaces, devices, neighbors, [core, office],
              {"10.0.0.30": (1e5, 2e6)})
    by = {n["id"]: n for n in t["nodes"]}
    link = {l["to"]: l for l in t["links"]}
    eq((by["router"]["parent"], by["sw:sw1"]["parent"], by["sw:sw1"]["port"], by["sw:sw1"]["local_port"]),
       ("internet", "router", "sfp1", "sfp1"), "core switch on the router's sfp1, through its own sfp1")
    eq((by["sw:sw2"]["parent"], by["sw:sw2"]["port"], by["sw:sw2"]["local_port"]), ("sw:sw1", "sfp5", "SFP1"),
       "office switch behind core's sfp5 (core's MAC table), uplink SFP1 (where the router's MAC is)")
    eq((by["dev:AA:00:00:00:00:10"]["parent"], by["dev:AA:00:00:00:00:10"]["port"]), ("sw:sw1", "sfp2"), "NAS on core sfp2")
    eq((by["dev:AA:00:00:00:00:20"]["parent"], by["dev:AA:00:00:00:00:20"]["port"]), ("sw:sw2", "Port1"),
       "PC on office Port1, not core's sfp5 (that port leads to a switch)")
    ok("dev:AA:00:00:00:00:02" not in by, "the switch's own address isn't a device")
    eq((by["nb:AA:00:00:00:00:03"]["type"], by["nb:AA:00:00:00:00:03"]["port"]), ("ap", "ether2"), "the AP, from LLDP")
    ok(by["dev:AA:00:00:00:00:30"]["parent"] == "nb:AA:00:00:00:00:03" and by["dev:AA:00:00:00:00:30"]["inferred"],
       "the laptop behind the AP: a guess")
    ph = by["unknown:ether5"]
    eq((ph["type"], by["dev:AA:00:00:00:00:50"]["parent"], by["dev:AA:00:00:00:00:51"]["parent"]),
       ("unknown", "unknown:ether5", "unknown:ether5"), "two devices on ether5: something between them")
    eq((link["sw:sw1"]["up"], link["sw:sw2"]["up"], link["sw:sw2"]["speed"]), (False, False, "10G"),
       "link state from the router port / switch port")
    eq((link["dev:AA:00:00:00:00:10"]["down_bps"], link["dev:AA:00:00:00:00:30"]["down_bps"]), (3e6, 2e6),
       "a device's rate: its switch port, or its own traffic")
    eq((link["router"]["down_bps"], link["router"]["up_bps"]), (5e6, 1e6), "Internet link: the WAN")
    office["uplink"] = {"parent": "router", "port": "ether5", "local_port": "SFP1"}
    t2 = build({"identity": "gw"}, ifaces, devices, neighbors, [core, office])
    n2 = {n["id"]: n for n in t2["nodes"]}["sw:sw2"]
    eq((n2["parent"], n2["port"], n2["how"]), ("router", "ether5", "set in Setup"), "set by hand: wins")
    core2 = dict(core, topo={"table": False, "hosts": []})
    t3 = build({"identity": "gw"}, ifaces, devices, neighbors, [core2])
    by3 = {n["id"]: n for n in t3["nodes"]}
    ok(by3["dev:AA:00:00:00:00:10"]["parent"] == "sw:sw1" and by3["dev:AA:00:00:00:00:10"]["inferred"],
       "no MAC table: devices on the switch's router port hang off it, as a guess")
    ok(any("no MAC table" in n for n in t3["notes"]), "and the page says why")
    seg = {"10.0.0.10": "vlan10-lan", "10.0.0.30": "vlan10-lan", "10.0.0.50": "vlan20-iot"}.get
    t4 = build({"identity": "gw"}, ifaces, devices, neighbors, [core, office], None, (), seg)
    by4 = {n["id"]: n for n in t4["nodes"]}
    eq((by4["dev:AA:00:00:00:00:10"]["vlan"], by4["dev:AA:00:00:00:00:50"]["vlan"], by4["dev:AA:00:00:00:00:20"]["vlan"]),
       ("vlan10-lan", "vlan20-iot", ""), "a device's VLAN is the router interface owning its address; none if unknown")
    eq(t4["vlans"], [{"name": "vlan10-lan", "devices": 2}, {"name": "vlan20-iot", "devices": 1}], "the VLANs in use, with counts")
    eq(by["dev:AA:00:00:00:00:10"]["vlan"], "", "no VLAN lookup given: nothing claimed")
    # A switch has a MAC per port. Its 100M management port is cabled to the core's Port24, which learns that one MAC
    # there, while the 10G uplink on sfp5 has devices behind it: the uplink wins, whatever order the MACs are tried in.
    core4 = dict(core, topo={"table": True, "hosts": core["topo"]["hosts"] + [("AA:00:00:00:00:62", "Port24")]})
    office4 = dict(office, uplink={}, sys={"mac": "AA:00:00:00:00:61", "macs": ["AA:00:00:00:00:61", "AA:00:00:00:00:62"]})
    t5 = build({"identity": "gw"}, ifaces, devices, neighbors, [core4, office4])
    n5 = {n["id"]: n for n in t5["nodes"]}["sw:sw2"]
    eq((n5["parent"], n5["port"]), ("sw:sw1", "sfp5"), "the office switch hangs off the uplink, not its management cable")


@test
def t_multi_switch_live():
    """Two switches at once: each polled on its own, link alerts per switch, both on the topology (the office
    one found behind the core one), managed from the API, and one going unreachable doesn't stop the other."""
    with Env() as e:
        a, b = e.connect_switches()
        eq((a, b, e.hub.switch_label(a), e.hub.switch_label(b)), ("sw1", "sw2", "core-switch", "office"), "ids and names")
        ok(wait_for(lambda: all(any(p.get("rx_bps") for p in e.hub.switches[s].ports) for s in (a, b)), 15), "both polled")
        st = e.hub.status()["switch"]
        eq((st["state"], st["count"], st["ok"]), ("ok", 2, 2), "status chip: two, both fine")
        snap = e.hub.snapshot()
        eq([(x["id"], len(x["ports"])) for x in snap["switches"]], [("sw1", 9), ("sw2", 10)], "snapshot lists both")
        ok(wait_for(lambda: all(l.topo.get("table") for l in e.hub.switches.values()), 40), "MAC tables read")
        ok(wait_for(lambda: len(e.hub.devices) >= 15, 15), "devices")
        topo = e.hub.topology_view()
        by = {n["id"]: n for n in topo["nodes"]}
        eq((by["sw:" + a]["parent"], by["sw:" + a]["port"]), ("router", "sfp-sfpplus1"), "core on the router")
        eq((by["sw:" + b]["parent"], by["sw:" + b]["port"], by["sw:" + b]["local_port"]), ("sw:" + a, "sfp5", "SFP1"),
           "office behind core's sfp5")
        eq((by["dev:F4:8E:38:10:00:80"]["parent"], by["dev:F4:8E:38:10:00:80"]["port"]), ("sw:" + b, "Port1"),
           "office PC on office Port1")
        e.world.sw_link[5] = False  # core's sfp5: the office switch's uplink
        ok(wait_for(lambda: any(t["key"] == "switch:sw1:sfp5" and "core-switch" in t["title"]
                                for t in e.hub.detector.list()), 15), "link alert names the switch")
        ok(wait_for(lambda: e.hub.switches[b].status["state"] == "error", 20), "the office switch goes unreachable")
        eq(e.hub.switches[a].status["state"], "ok", "the core one keeps polling")
        eq(e.hub.status()["switch"]["state"], "error", "the chip says so")
        e.world.sw_link[5] = True
        ok(wait_for(lambda: e.hub.switches[b].status["state"] == "ok", 20), "and comes back")
        httpd, _ = make_server(e.hub, "127.0.0.1", 0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = httpd.server_address[1]
        h = {"X-MCC": "1"}
        try:
            st_, body, _ = _req(port, "GET", "/api/topology")
            ok(st_ == 200 and any(n["id"] == "sw:" + b for n in body["nodes"]), "GET /api/topology")
            st_, body, _ = _req(port, "POST", "/api/switches/" + b, {"name": "Office", "uplink": {"parent": "nope"}}, h)
            eq(st_, 400, "an uplink to a switch that doesn't exist is refused")
            st_, body, _ = _req(port, "POST", "/api/switches/" + b,
                                {"name": "Office", "uplink": {"parent": "router", "port": "ether4"}}, h)
            eq((st_, e.hub.switch_label(b), e.hub.switch_cfg(b)["uplink"]["port"]), (200, "Office", "ether4"), "renamed, uplink set")
            eq({n["id"]: n for n in e.hub.topology_view()["nodes"]}["sw:" + b]["how"], "set in Setup", "the map follows")
            st_, _, _ = _req(port, "GET", "/api/switch/probe?id=" + b)
            eq(st_, 200, "probe one switch")
            st_, _, _ = _req(port, "POST", "/api/disconnect", {"what": "switch", "id": b}, h)
            eq((st_, e.hub.switches[b].status["state"]), (200, "off"), "disconnect one")
            eq(e.hub.switches[a].status["state"], "ok", "the other carries on")
            st_, _, _ = _req(port, "POST", "/api/switches/{}/remove".format(b), {}, h)
            eq(st_, 400, "remove needs confirm")
            st_, _, _ = _req(port, "POST", "/api/switches/{}/remove".format(b), {"confirm": True}, h)
            eq((st_, [c["id"] for c in e.cfg.get("switches")], b in e.hub.switches), (200, ["sw1"], False), "removed")
            st_, _, _ = _req(port, "POST", "/api/switches/nope", {"name": "x"}, h)
            eq(st_, 404, "unknown switch -> 404")
        finally:
            httpd.shutdown()
            httpd.server_close()


# ============================================================================================
# web server
# ============================================================================================
@test
def t_server_restart_reuses_its_port():
    """A restarted console can bind its port at once, even while the old one's connections linger (a browser keeps one
    open): without SO_REUSEADDR the service fails with 'Address already in use' for about a minute after every restart."""
    if sys.platform.startswith("win"):
        return  # Windows binds exclusively on purpose: a second copy must never share the port
    with Env() as e:
        httpd, _ = make_server(e.hub, "127.0.0.1", 0)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        keep = http.client.HTTPConnection("127.0.0.1", port, timeout=10)  # a browser's keep-alive connection, left open
        keep.request("GET", "/api/build", headers={"Host": "127.0.0.1:{}".format(port)})
        keep.getresponse().read()
        httpd.shutdown()
        httpd.server_close()
        try:
            again, _ = make_server(e.hub, "127.0.0.1", port)
            again.server_close()
        except OSError as err:
            ok(False, "the port is still held after a restart: {}".format(err))
        finally:
            keep.close()
        # ...but two live copies still can't share it
        first, _ = make_server(e.hub, "127.0.0.1", 0)
        try:
            make_server(e.hub, "127.0.0.1", first.server_address[1])
            ok(False, "a second copy bound the same port")
        except OSError:
            ok(True, "a second live copy is still refused")
        finally:
            first.server_close()


def _req(port, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"Host": "127.0.0.1:{}".format(port)}
    h.update(headers or {})
    data = json.dumps(body).encode() if body is not None else None
    if data:
        h["Content-Type"] = "application/json"
    c.request(method, path, body=data, headers=h)
    r = c.getresponse()
    raw = r.read()
    c.close()
    try:
        return r.status, json.loads(raw), r
    except ValueError:
        return r.status, raw, r


@test
def t_server_security():
    with Env() as e:
        httpd, token = make_server(e.hub, "127.0.0.1", 0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = httpd.server_address[1]
        try:
            eq(token, "", "no token on loopback")
            st, body, _ = _req(port, "GET", "/api/state")
            eq(st, 200, "state")
            ok("snapshot" in body and "threats" in body, "state payload")
            ok("password" not in json.dumps(body["config"]), "no password in config")
            st, _, _ = _req(port, "GET", "/api/state", headers={"Host": "evil.example:{}".format(port)})
            eq(st, 403, "foreign Host header (DNS rebinding) refused")
            st, _, _ = _req(port, "POST", "/api/actions/propose", {"kind": "block_ip", "params": {"ip": "1.2.3.4"}})
            eq(st, 403, "POST without X-MCC refused")
            st, _, _ = _req(port, "POST", "/api/actions/propose", {"kind": "block_ip", "params": {"ip": "1.2.3.4"}},
                            {"X-MCC": "1", "Origin": "http://evil.example"})
            eq(st, 403, "cross-origin POST refused")
            st, prop, _ = _req(port, "POST", "/api/actions/propose", {"kind": "block_ip", "params": {"ip": "1.2.3.4"}},
                               {"X-MCC": "1", "Origin": "http://127.0.0.1:{}".format(port)})
            eq(st, 200, "same-origin POST works")
            st, _, _ = _req(port, "POST", "/api/actions/{}/confirm".format(prop["id"]), {}, {"X-MCC": "1"})
            eq(st, 400, "confirm needs an explicit confirm:true")
            ok(not e.world.blocked("1.2.3.4"), "still not blocked")
            st, err, _ = _req(port, "POST", "/api/settings", {"lan_networks": ["not-a-net"]}, {"X-MCC": "1"})
            eq(st, 400, "bad settings refused")
            st, _, _ = _req(port, "POST", "/api/settings", {"detect": {"nope": 1}}, {"X-MCC": "1"})
            eq(st, 400, "unknown setting refused")
            t = e.hub.detector.raise_threat("watchport", "192.168.88.21:6667", "medium", "IRC", "x", time.time(),
                                            subject="192.168.88.21", role="host")
            st, _, _ = _req(port, "POST", "/api/threats/{}/ignore".format(t["id"]), {"scope": "subject_any"})
            eq(st, 403, "ignore needs X-MCC like every change")
            st, r, _ = _req(port, "POST", "/api/threats/{}/ignore".format(t["id"]),
                            {"scope": "subject", "duration": "7d", "note": "IRC client"}, {"X-MCC": "1"})
            eq((st, r["threat"]["status"], r["ignore"]["scope"]), (200, "ignored", "subject"), "ignore via API")
            st, _, _ = _req(port, "POST", "/api/threats/{}/ignore".format(t["id"]), {"duration": "forever"}, {"X-MCC": "1"})
            eq(st, 400, "bad duration")
            st, lst, _ = _req(port, "GET", "/api/ignore")
            eq(len(lst["rules"]), 1, "listed")
            st, _, _ = _req(port, "POST", "/api/ignore", {"subject": "not an ip", "rule": "*"}, {"X-MCC": "1"})
            eq(st, 400, "manual rule validated")
            st, _, _ = _req(port, "POST", "/api/ignore/{}/remove".format(r["ignore"]["id"]), {}, {"X-MCC": "1"})
            eq(st, 200, "removed")
            st, _, _ = _req(port, "POST", "/api/ignore/I9999/remove", {}, {"X-MCC": "1"})
            eq(st, 404, "unknown rule")
            st, bi, _ = _req(port, "GET", "/api/build")
            eq((st, bi["build"] == bi["build_disk"], len(bi["build"])), (200, True, 16), "build ids match on a fresh start")
            import mcc.server as srv_mod
            web_file = srv_mod.WEB / "index.html"
            orig = web_file.read_bytes()
            try:
                web_file.write_bytes(orig + b"\n<!-- changed -->")
                st, bi2, _ = _req(port, "GET", "/api/build")
                ok(bi2["build_disk"] != bi2["build"], "files changed on disk without a restart are noticed")
            finally:
                web_file.write_bytes(orig)
            st, bi3, _ = _req(port, "GET", "/api/build")
            eq(bi3["build_disk"], bi3["build"], "and match again once restored")
            st, _, _ = _req(port, "GET", "/../../mcc/config.py")
            eq(st, 404, "path traversal")
            st, html, r = _req(port, "GET", "/")
            eq(st, 200, "index")
            ok("default-src 'self'" in r.getheader("Content-Security-Policy", ""), "CSP header")
            st, _, _ = _req(port, "POST", "/api/connect", {"router": {"host": "127.0.0.1", "user": "admin", "password": "bad",
                                                                       "scheme": "http", "port": e.router.server_address[1]}},
                            {"X-MCC": "1"})
            eq(st, 409, "bad router password is reported, not crashed")
            ok("demo" not in (e.dir / "config.json").read_text(encoding="utf-8"), "password never written to disk")
            # the live stream starts with the full state
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            c.request("GET", "/api/stream", headers={"Host": "127.0.0.1:{}".format(port)})
            r = c.getresponse()
            first = r.fp.readline().decode()
            eq(first.strip(), "event: state", "SSE starts with state")
            c.close()
        finally:
            httpd.shutdown()
            httpd.server_close()


@test
def t_server_token_when_exposed():
    with Env(connect=False) as e:
        httpd, token = make_server(e.hub, "0.0.0.0", 0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = httpd.server_address[1]
        try:
            ok(len(token) > 16, "token generated")
            st, _, _ = _req(port, "GET", "/api/state")
            eq(st, 401, "no token -> 401")
            st, _, r = _req(port, "GET", "/?token=" + token)
            eq(st, 200, "token in URL")
            cookie = r.getheader("Set-Cookie", "")
            ok("HttpOnly" in cookie and "SameSite=Strict" in cookie, "cookie set")
            st, _, _ = _req(port, "GET", "/api/state", headers={"Cookie": cookie.split(";")[0]})
            eq(st, 200, "cookie accepted")
            st, _, _ = _req(port, "GET", "/api/state?token=wrong")
            eq(st, 401, "wrong token")
        finally:
            httpd.shutdown()
            httpd.server_close()


@test
def t_replace_running_instance():
    """`mcc.py --replace` restarts: a current copy is asked to shut down (per-run secret); an older
    copy without a run file is found by its port and stopped; a non-MCC listener is never touched."""
    import subprocess
    from mcc import runctl
    tmp = Path(tempfile.mkdtemp(prefix="mcc-replace-"))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    procs = []

    def launch(name, *extra):
        p = subprocess.Popen([sys.executable, str(ROOT / "mcc.py"), "--demo", "--no-browser", "--port", str(port),
                              "--data", str(tmp / name)] + list(extra),
                             cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        procs.append(p)
        return p

    def serving(p):
        try:
            info = json.loads(runctl.run_file(port).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        return info.get("pid") == p.pid and runctl.port_in_use(port)

    try:
        a = launch("a")
        ok(wait_for(lambda: serving(a), 30), "first copy serving")
        st, _, _ = _req(port, "POST", "/api/admin/shutdown", {}, {"X-MCC": "1"})
        eq(st, 403, "shutdown without the secret is refused")
        st, _, _ = _req(port, "POST", "/api/admin/shutdown", {}, {"X-MCC": "1", "X-MCC-Secret": "guess"})
        eq(st, 403, "wrong secret refused")
        b = launch("b", "--replace")
        ok(wait_for(lambda: a.poll() is not None, 20), "first copy exited")
        eq(a.returncode, 0, "it shut down cleanly (not killed)")
        ok(wait_for(lambda: serving(b), 30), "second copy took over the port")
        # an older copy has no run file: found by the port, confirmed to be MCC, stopped
        runctl.run_file(port).unlink()
        c = launch("c", "--replace")
        ok(wait_for(lambda: b.poll() is not None, 25), "old-style copy stopped by its port")
        ok(wait_for(lambda: serving(c), 30), "third copy serving")
        # something that isn't MCC on the port is left alone
        with socket.socket() as other:
            other.bind(("127.0.0.1", 0))
            other.listen(16)
            oport = other.getsockname()[1]
            msgs = []
            ok(not runctl.stop_existing(oport, log=msgs.append), "refuses to stop a non-MCC listener")
            ok(any("isn't MCC" in m for m in msgs), "and says why")
            ok(runctl.port_in_use(oport), "the other listener is untouched")
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()
            if p.stdout:
                p.stdout.close()
        try:
            runctl.run_file(port).unlink()
        except OSError:
            pass
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_service_mode():
    """How the Debian service runs MCC: settings from the environment, a fixed token so the URL survives
    restarts, data in --data, and an unattended reconnect with the password from the env file."""
    import subprocess
    from mcc import runctl
    w = sim.World(script=False).start()
    router = sim.serve(sim.make_router(w))
    tmp = Path(tempfile.mkdtemp(prefix="mcc-svc-"))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    # as left behind by connecting once from Setup: address and user, never a password
    (tmp / "config.json").write_text(json.dumps({
        "router": {"host": "127.0.0.1", "user": "admin", "scheme": "http", "port": router.server_address[1]},
        "collectors": {"bind": "127.0.0.1", "flow_port": 0, "syslog_port": 0}}), encoding="utf-8")
    token = "fixed-token-for-the-service-1234"
    procs = []

    def start(password):
        env = dict(os.environ, MCC_BIND="0.0.0.0", MCC_PORT=str(port), MCC_DATA=str(tmp), MCC_TOKEN=token,
                   MCC_ROUTER_PASSWORD=password, PYTHONUNBUFFERED="1")
        p = subprocess.Popen([sys.executable, str(ROOT / "mcc.py"), "--no-browser"], cwd=str(ROOT), env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        procs.append(p)
        return p

    def status(tok=token):
        st, body, _ = _req(port, "GET", "/api/status?token=" + tok)
        return st, body

    try:
        p = start("demo")
        ok(wait_for(lambda: runctl.port_in_use(port), 30), "service is listening")
        eq(status("wrong-token")[0], 401, "the token is required on 0.0.0.0")
        ok(wait_for(lambda: status()[1]["router"]["state"] == "ok", 30), "reconnected to the router unattended")
        ok("demo" not in (tmp / "config.json").read_text(encoding="utf-8"), "the password never reaches the data dir")
        ok(runctl.stop_existing(port, log=lambda m: None), "stops cleanly")
        ok(wait_for(lambda: p.poll() is not None, 15), "process exited")
        p2 = start("not-the-password")
        ok(wait_for(lambda: runctl.port_in_use(port), 30), "restarted with the same URL")
        eq(status()[0], 200, "the same token still works after a restart")
        time.sleep(3)
        ok(status()[1]["router"]["state"] != "ok", "a wrong password doesn't connect")
        runctl.stop_existing(port, log=lambda m: None)
        wait_for(lambda: p2.poll() is not None, 15)
        out = p2.stdout.read()
        eq(out.count("retrying"), 1, "and it isn't retried (no account lockout): {}".format(out[-300:]))
        # data/... paths follow --data
        cfg = Config(tmp)
        eq(cfg.resolve("data/blocklist.txt"), tmp / "blocklist.txt", "data/ paths resolve inside --data")
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
            if p.stdout:
                p.stdout.close()
        router.shutdown()
        w.stop()
        shutil.rmtree(tmp, ignore_errors=True)


@test
def t_live_feed_backpressure():
    """A burst of threat updates is coalesced into the 1 s tick, and a browser that can't keep up
    loses stale ticks instead of being forced to resync (which rebuilt its page)."""
    with Env() as e:
        q = e.hub.bus.subscribe()
        try:
            now = time.time()
            for i in range(300):  # a scan hammering one threat
                e.hub.detector.raise_threat("scan", "203.0.113.200", "high", "Port scan", "x", now + i * 0.001,
                                            subject="203.0.113.200", role="attacker", evidence=[(now, "probe {}".format(i))])
            time.sleep(2.5)
            events = []
            while not q.empty():
                events.append(q.get_nowait())
            threat_events = [d for ev, d in events if ev == "threat" and d.get("key") == "203.0.113.200"]
            ok(1 <= len(threat_events) <= 3, "300 updates -> {} coalesced threat events".format(len(threat_events)))
            eq(threat_events[-1]["count"], 300, "the coalesced event carries the latest state")
            # now stop reading: ticks pile up to the backlog limit, then are skipped -- no resync
            time.sleep(14)
            st = e.hub.status()["server"]
            ok(st["ticks_skipped"] > 0, "stale ticks skipped for a slow client ({})".format(st))
            eq(st["resyncs"], 0, "no forced resync")
            ok(q.qsize() <= e.hub.bus.TICK_BACKLOG + 5, "backlog stays bounded ({})".format(q.qsize()))
            ok(st["tick_ms"] > 0, "tick time is reported")
        finally:
            e.hub.bus.unsubscribe(q)


@test
def t_setup_offers_to_remove_old_flow_target():
    """Moving MCC (PC -> VM): the router still exports to the old address. The plan offers, unticked,
    to remove IPFIX targets on MCC's port pointing elsewhere."""
    with Env() as e:
        e.world.add("/ip/traffic-flow/target", {"dst-address": "192.168.88.250", "port": str(e.hub.collector_port("flow")),
                                                "version": "ipfix"})
        e.world.add("/ip/traffic-flow/target", {"dst-address": "192.168.88.251", "port": "9995", "version": "9"})
        plan = e.hub.setup.plan()
        stale = next((i for i in plan["items"] if i["id"] == "stale"), None)
        ok(stale, "stale target item offered")
        eq((stale["status"], len(stale["changes"])), ("optional", 1), "optional, only the same-port IPFIX target")
        ok("192.168.88.250" in stale["changes"][0]["cli"], "names the old address")
        e.hub.setup.apply(plan["id"], ["flows", "stale"])
        addrs = sorted(t["dst-address"] for t in e.world.tables["/ip/traffic-flow/target"])
        eq(addrs, ["127.0.0.1", "192.168.88.251"], "old MCC target removed, unrelated collector kept")


# ============================================================================================
# ============================================================================================
# advisor: findings, fixes (apply -> undo), diagnostics
# ============================================================================================
def _advice(e, fix_id, inputs=None):
    return e.hub.actions.propose("advice_fix", {"fix_id": fix_id, "inputs": inputs or {}}, "test")


def _keys(e):
    return {f["key"]: f for f in e.hub.advisor.refresh()["findings"]}


@test
def t_advisor_findings():
    with Env() as e:
        wait_for(lambda: e.hub.wan_ifaces() and e.hub.router_nets, 5)
        k = _keys(e)
        for key in ("sec.upnp", "sec.svc.telnet", "sec.svc.ftp", "sec.svc.api", "sec.ssh.crypto", "sys.update",
                    "perf.sqm"):
            ok(key in k, "{} should be found on the demo router (got {})".format(key, sorted(k)))
        ok(k["sec.svc.telnet"]["fix"], "telnet has a fix")
        # the tests connect to the router over plain HTTP, so MCC itself depends on the www service
        ok("sec.svc.www" in k and k["sec.svc.www"]["fix"] is None and k["sec.svc.www"]["manual"],
           "MCC's own service is explained, never offered for shutdown")
        ok(k["sys.update"]["fix"] is None and k["sys.update"]["manual"], "updates are manual-only")
        ok(k["perf.sqm"]["fix"]["inputs"], "SQM asks for the line speed")
        ins = {i["name"]: i for i in k["perf.sqm"]["fix"]["inputs"]}
        ok(ins["down_mbps"]["estimate"], "with no line speed in Settings the default is labelled an estimate")
        e.hub.cfg.update({"wan": {"down_mbps": 500, "up_mbps": 100}})
        ins = {i["name"]: i for i in _keys(e)["perf.sqm"]["fix"]["inputs"]}
        eq((ins["down_mbps"]["default"], ins["up_mbps"]["default"], ins["down_mbps"]["estimate"]), (500.0, 100.0, False),
           "the speed set in Settings is used as is")
        order = [f["severity"] for f in e.hub.advisor.view()["findings"]]
        eq(order, sorted(order, key=lambda s: {"high": 0, "medium": 1, "low": 2, "info": 3}[s]), "most severe first")


@test
def t_advisor_upnp_apply_undo():
    with Env() as e:
        _keys(e)
        a = _advice(e, "upnp_off")
        eq(a["status"], "pending", "proposal only")
        eq(e.world.single["/ip/upnp"]["enabled"], "true", "nothing changed by proposing")
        ok("enabled=no" in a["changes"][0]["cli"], "shows the exact terminal command: " + a["changes"][0]["cli"])
        done = e.hub.actions.confirm(a["id"])
        eq(done["status"], "done", "applied")
        eq(e.world.single["/ip/upnp"]["enabled"], "false", "UPnP off")
        eq(done["restore"][0]["body"], {"enabled": "true"}, "the old value was remembered at confirm time")
        ok("sec.upnp" not in wait_for(lambda: (lambda k: k if "sec.upnp" not in k else None)(_keys(e)), 5),
           "the finding goes away once it's fixed")
        u = e.hub.actions.undo(a["id"])
        eq(u["status"], "undone", "undone")
        eq(e.world.single["/ip/upnp"]["enabled"], "true", "UPnP back on")


@test
def t_advisor_service_off_and_lockout_guard():
    with Env() as e:
        _keys(e)
        try:
            _advice(e, "service_off:www")
            raise AssertionError("turning off the service MCC uses must be refused")
        except ActionError as err:
            ok("MCC is connected" in str(err), "refusal explains why: " + str(err))
        try:
            _advice(e, "service_off:ssh")
            raise AssertionError("only insecure services are offered")
        except ActionError:
            pass
        a = _advice(e, "service_off:telnet")
        e.hub.actions.confirm(a["id"])
        row = next(r for r in e.world.tables["/ip/service"] if r["name"] == "telnet")
        eq(row["disabled"], "true", "telnet disabled")
        e.hub.actions.undo(a["id"])
        eq(row["disabled"], "false", "telnet back on")


@test
def t_advisor_refuses_when_router_changed():
    with Env() as e:
        _keys(e)
        a = _advice(e, "upnp_off")
        e.world.single["/ip/upnp"]["enabled"] = "false"  # someone turned it off meanwhile
        done = e.hub.actions.confirm(a["id"])
        eq(done["status"], "failed", "refused")
        ok("changed since" in done["error"], "says why: " + done["error"])
        eq(done["steps"], [], "nothing was run")
        ok(not done["undo"]["possible"], "no undo offered for a change that never happened")


@test
def t_advisor_sqm_fasttrack_and_removal():
    with Env() as e:
        wait_for(lambda: e.hub.wan_ifaces() and e.hub.router_nets, 5)
        _keys(e)
        for bad in ({}, {"down_mbps": "x", "up_mbps": 10, "percent": 95},
                    {"down_mbps": 100, "up_mbps": 10, "percent": 10}):
            try:
                _advice(e, "sqm_enable", bad)
                raise AssertionError("bad input must be refused: {}".format(bad))
            except ActionError:
                pass
        a = _advice(e, "sqm_enable", {"down_mbps": 500, "up_mbps": 50, "percent": 90})
        paths = [(c["method"], c["path"].split("/*")[0]) for c in a["changes"]]
        ok(("PATCH", "/ip/firewall/filter") in paths, "FastTrack is switched off in the same proposal: {}".format(paths))
        eq(paths[-1], ("PATCH", "/ip/firewall/filter"), "FastTrack goes off last, after the queue was created")
        ok(any("FastTrack" in w for w in a["warnings"]), "and the cost is stated")
        simple = next(c for c in a["changes"] if c["path"] == "/queue/simple")
        eq(simple["body"]["max-limit"], "45M/450M", "90% of 500/50, upload first")
        ok(simple["body"]["comment"].startswith("mcc:"), "tagged for the removal sweep")
        e.hub.actions.confirm(a["id"])
        ft = [r for r in e.world.tables["/ip/firewall/filter"] if r.get("action") == "fasttrack-connection"]
        ok(ft and all(r["disabled"] == "true" for r in ft), "FastTrack is off")
        eq(len(e.world.tables["/queue/simple"]), 1, "queue created")
        eq([r["name"] for r in e.world.tables["/queue/type"]], ["mcc-fqcodel"], "queue type created")
        ok("perf.sqm" not in _keys(e), "SQM is no longer suggested once queues exist")
        removal = e.hub.setup.removal_plan()["items"][0]["changes"]
        ok(any("/queue/simple/" in c["path"] for c in removal) and any("/queue/type/" in c["path"] for c in removal),
           "the removal sweep covers the advisor's queues")
        ok(any(c["method"] == "PATCH" and c["path"].startswith("/ip/firewall/filter/") and c["body"] == {"disabled": "no"}
               for c in removal), "and turns FastTrack back on, so removing the queue doesn't leave neither")
        try:
            _advice(e, "sqm_enable", {"down_mbps": 500, "up_mbps": 50, "percent": 90})
            raise AssertionError("a second set of queues must be refused")
        except ActionError:
            pass
        e.hub.actions.undo(a["id"])
        eq(e.world.tables["/queue/simple"], [], "queue removed")
        eq(e.world.tables["/queue/type"], [], "queue type removed")
        ok(all(r["disabled"] == "false" for r in ft), "FastTrack back on")


@test
def t_advisor_dismiss_and_snooze():
    with Env() as e:
        _keys(e)
        v = e.hub.advisor.dismiss("sec.upnp", 0, "I use it")
        ok("sec.upnp" not in {f["key"] for f in v["findings"]}, "hidden when dismissed")
        ok("sec.upnp" in {f["key"] for f in v["dismissed"]}, "listed under dismissed")
        e.hub.advisor.refresh()
        ok("sec.upnp" not in {f["key"] for f in e.hub.advisor.view()["findings"]}, "stays hidden across a re-analysis")
        e.hub.advisor.dismiss("sec.ssh.crypto", 1, "")
        e.hub.advisor.dismissed["sec.ssh.crypto"]["until"] = time.time() - 5  # the snooze ran out
        ok("sec.ssh.crypto" in {f["key"] for f in e.hub.advisor.view()["findings"]}, "snooze expires")
        e.hub.advisor.restore("sec.upnp")
        ok("sec.upnp" in {f["key"] for f in e.hub.advisor.view()["findings"]}, "restored")
        e.hub.advisor.dismiss("sys.update", 0, "")
        ok("sys.update" in Hub(e.cfg, e.dir).advisor.dismissed, "survives a restart")


@test
def t_advisor_diagnose():
    with Env() as e:
        wait_for(lambda: e.hub.gateways, 5)
        r = e.hub.advisor.diagnose()
        eq(r["verdict"]["level"], "ok", "healthy: " + str(r["verdict"]))
        ok(any(x["id"] == "dns" and x["ok"] for x in r["results"]), "DNS tested")
        e.world.ping_down = {"dns"}
        ok("names" in e.hub.advisor.diagnose()["verdict"]["title"], "DNS-only failure is named")
        e.world.ping_down = {"internet"}
        ok("past your router" in e.hub.advisor.diagnose()["verdict"]["text"], "upstream failure is named")
        e.world.ping_down = set(e.hub.gateways)
        ok("gateway" in e.hub.advisor.diagnose()["verdict"]["title"], "gateway failure is named")


@test
def t_advisor_http_api():
    with Env() as e:
        _keys(e)
        srv, _tok = make_server(e.hub, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]

        def call(method, path, body=None):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            c.request(method, path, json.dumps(body) if body is not None else None,
                      {"X-MCC": "1", "Content-Type": "application/json"})
            r = c.getresponse()
            return r.status, json.loads(r.read() or b"null")
        try:
            st, v = call("GET", "/api/advisor")
            eq(st, 200, "advisor view")
            ok(v["findings"], "findings listed")
            st, v = call("POST", "/api/advisor/sec.upnp/dismiss", {"days": 7})
            eq(st, 200, "dismiss")
            st, v = call("POST", "/api/advisor/nope/dismiss", {})
            eq(st, 409, "unknown finding")
            st, v = call("POST", "/api/advisor/diagnose", {})
            eq(st, 200, "diagnose")
            st, v = call("POST", "/api/actions/propose", {"kind": "advice_fix", "params": {"fix_id": "service_off:www"}})
            eq(st, 409, "lockout guard reaches the API")
        finally:
            srv.shutdown()


def _open_wan_input(e):
    """The demo router has the stock 'drop everything not from the LAN' rule; take it out."""
    rows = e.world.tables["/ip/firewall/filter"]
    rows[:] = [r for r in rows if not (r.get("chain") == "input" and r.get("in-interface-list") == "!LAN")]


@test
def t_advisor_wan_exposure_and_restrict():
    with Env() as e:
        wait_for(lambda: e.hub.wan_ifaces() and e.hub.router_nets, 5)
        k = _keys(e)
        ok("sec.wan.input" not in k and not [x for x in k if x.startswith("sec.exposed.")],
           "a router with the stock input drop is not flagged")
        # an accept-everything rule ahead of the drop makes the drop useless
        e.world.tables["/ip/firewall/filter"].insert(0, {".id": "*F0", "chain": "input", "action": "accept",
                                                         "disabled": "false", "comment": "oops"})
        ok("sec.wan.input" in _keys(e), "an accept-all ahead of the drop leaves the router exposed")
        e.world.tables["/ip/firewall/filter"].pop(0)
        _open_wan_input(e)
        k = _keys(e)
        f = k["sec.wan.input"]
        ok(f["severity"] == "high" and f["fix"] is None and f["manual"], "input-chain changes are guidance only")
        ok("bruteforce" in f["rules"], "linked to the detections it answers")
        ok(any("accept src-address=" in s for s in f["manual"]), "the guidance keeps MCC's own access")
        ok("sec.exposed.winbox" in k and k["sec.exposed.winbox"]["fix"], "winbox can be limited to your networks")
        a = _advice(e, "service_restrict:winbox")
        addr = a["changes"][0]["body"]["address"]
        ok("192.168.88.0/24" in addr and "127.0.0.1/32" in addr, "allowed: the LAN and MCC's own address: " + addr)
        e.hub.actions.confirm(a["id"])
        row = next(r for r in e.world.tables["/ip/service"] if r["name"] == "winbox")
        eq(row["address"], addr, "applied")
        ok("sec.exposed.winbox" not in _keys(e), "the finding clears")
        e.hub.actions.undo(a["id"])
        eq(row["address"], "", "address list put back")
        # the service MCC itself uses can be limited, but only with MCC's own address kept in
        b = _advice(e, "service_restrict:www")
        ok("127.0.0.1/32" in b["changes"][0]["body"]["address"], "MCC keeps its own access")
        ok(b["params"]["acknowledge_risk"] is False and any("DANGER" in w for w in b["warnings"]),
           "limiting the service MCC connects through needs an explicit acknowledgement (NAT can make MCC's address differ)")
        try:
            e.hub.actions.confirm(b["id"])
            raise AssertionError("must not run without the acknowledgement")
        except ActionError:
            pass
        e.hub.actions.dismiss(b["id"])
        e.hub._mcc_ip = ""
        e.cfg.update({"collectors": {"advertise_ip": ""}})
        e.hub.router_host_ip = ""
        try:
            e.hub.mcc_ip = lambda: ""
            _advice(e, "service_restrict:www")
            raise AssertionError("must refuse when MCC can't name its own address")
        except ActionError:
            pass


@test
def t_advisor_fasttrack():
    with Env() as e:
        wait_for(lambda: e.hub.wan_ifaces(), 5)
        ft = [r for r in e.world.tables["/ip/firewall/filter"] if r.get("action") == "fasttrack-connection"]
        ft[0]["disabled"] = "true"
        ok("perf.fasttrack" not in _keys(e), "not suggested while the CPU is idle")
        with e.hub.lock:
            e.hub.health_hist.extend((time.time(), 85.0, 40.0) for _ in range(40))
        k = _keys(e)
        ok("perf.fasttrack" in k, "suggested when the CPU is busy and FastTrack is off")
        a = _advice(e, "fasttrack_on")
        body = a["changes"][0]["body"]
        ok(body["comment"].startswith("mcc:") and body["chain"] == "forward", "tagged forward rule")
        ok(any("skips" in w for w in a["warnings"]), "the trade-off is stated")
        e.hub.actions.confirm(a["id"])
        rules = e.world.tables["/ip/firewall/filter"]
        mine = [r for r in rules if r.get("comment", "").startswith("mcc: FastTrack")]
        eq(len(mine), 1, "rule created")
        ok(rules.index(mine[0]) < min(i for i, r in enumerate(rules) if r.get("chain") == "forward" and r.get("disabled") == "false"
                                                  and not r.get("comment", "").startswith("mcc:")),
           "placed ahead of the other active forward rules")
        ok("perf.fasttrack" not in _keys(e), "gone once on")
        e.hub.actions.undo(a["id"])
        ok(not [r for r in rules if r.get("comment", "").startswith("mcc: FastTrack")], "removed by undo")
        # queues and FastTrack don't mix
        e.world.tables["/queue/simple"].append({".id": "*Q1", "name": "mine", "target": "192.168.88.0/24", "disabled": "false"})
        ok("perf.fasttrack" not in _keys(e), "not suggested while queues exist")
        try:
            _advice(e, "fasttrack_on")
            raise AssertionError("must refuse when it would defeat the queues")
        except ActionError:
            pass


@test
def t_advisor_link_health():
    with Env() as e:
        wait_for(lambda: e.hub.ifaces, 5)
        _keys(e)  # baseline: existing counters are not "new"
        ok(not [x for x in _keys(e) if x.startswith("rel.")], "steady counters raise nothing")
        with e.hub.lock:
            e.hub.ifaces["ether2"]["rx_err"] += 60
            e.hub.ifaces["ether3"]["link_downs"] += 5
        k = _keys(e)
        ok("rel.errors.ether2" in k and k["rel.errors.ether2"]["manual"], "new errors on ether2 are reported with steps")
        ok("rel.flap.ether3" in k, "a flapping port is reported")
        ok("rel.errors.ether4" not in k, "other ports are left alone")
        e.hub.advisor._seen["err:ether2"] = time.time() - 4000  # nothing new for a long while
        ok("rel.errors.ether2" not in _keys(e), "it clears once the errors stop")
        a, b = e.connect_switches()
        wait_for(lambda: e.hub.switches[a].ports, 8)
        with e.hub.lock:
            port = next(p for p in e.hub.switches[a].ports if p.get("link"))
            port["full_duplex"] = False
            pname = port["name"]
        ok("rel.port.{}.{}".format(a, pname) in _keys(e), "half duplex on a switch port is reported")


@test
def t_advisor_top_talker():
    with Env() as e:
        wait_for(lambda: e.hub.wan_ifaces(), 5)
        e.hub.cfg.update({"wan": {"down_mbps": 100, "up_mbps": 20}})
        wan = sorted(e.hub.wan_ifaces())[0]
        with e.hub.lock:
            for _ in range(60):
                e.hub.iface_hist[wan].append((time.time(), 80e6, 5e6))
            e.hub.last_hosts = [{"ip": "192.168.88.30", "name": "nas", "down": 60e6, "up": 1e6},
                                {"ip": "192.168.88.22", "name": "laptop", "down": 5e6, "up": 1e6}]
        f = _keys(e).get("perf.hog")
        ok(f is not None and "nas" in f["title"], "the device using most of the line is named")
        eq(f["hosts"][0], "192.168.88.30", "with its address, for the host drawer")
        with e.hub.lock:
            e.hub.last_hosts = [{"ip": "192.168.88.30", "name": "nas", "down": 10e6, "up": 1e6},
                                {"ip": "192.168.88.22", "name": "laptop", "down": 9e6, "up": 1e6}]
        ok("perf.hog" not in _keys(e), "not raised when the load is shared")


@test
def t_advisor_empty_firewall_and_flows_warning():
    with Env() as e:
        wait_for(lambda: e.hub.wan_ifaces(), 5)
        e.world.tables["/ip/firewall/filter"][:] = []  # no rules at all: the most exposed router there is
        ok("sec.wan.input" in _keys(e), "an empty input chain is flagged, not skipped")
        e.world.tables["/ip/firewall/filter"][:] = [r for r in [{".id": "*1", "chain": "forward", "action": "accept",
                                                                 "disabled": "false"}]]
        with e.hub.lock:
            e.hub.health_hist.extend((time.time(), 85.0, 40.0) for _ in range(40))
        e.hub.status = lambda: {"flows": {"live": False}}
        a = _advice(e, "fasttrack_on")
        ok(not any("traffic view" in w for w in a["warnings"]), "no telemetry warning while flow export is off")
        e.hub.status = lambda: {"flows": {"live": True}}
        b = _advice(e, "fasttrack_on")
        ok(any("traffic view" in w for w in b["warnings"]), "warns that FastTrack hides traffic from MCC when flows are live")
        ok("MCC's own traffic view" in " ".join(_keys(e)["perf.fasttrack"]["evidence"]), "and so does the finding")


@test
def t_capture_absent_field():
    class Fake:
        def get(self, path):
            return {"name": "winbox"}  # RouterOS leaves an empty address out
    rec = {}
    ActionEngine._capture(Fake(), rec, {"method": "PATCH", "path": "/ip/service/*1",
                                       "capture": {"read": "/ip/service/*1", "fields": ["address"]}})
    eq(rec["restore"][0]["body"], {"address": ""}, "an absent field is restored as empty, not skipped")
    from mcc.actions import _norm
    eq(_norm(None), "", "None compares as empty")


# ============================================================================================
# qBittorrent
# ============================================================================================
def _fake_qbt(sess):
    """A minimal stand-in for the qBittorrent WebUI API, enough to test mcc/qbt.py: login
    (session cookie), torrents/info, and stop/start -- only one of which `sess["modern"]` says
    actually works, so the other 404s and the client must fall back. sess["v52"] makes login behave
    like qBittorrent 5.2 (204, QBT_SID_<port>, 401 on a wrong password)."""
    import http.server

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _authed(self):
            sent = [c.strip() for c in (self.headers.get("Cookie") or "").split(";")]
            return sess.get("sid") and "{}={}".format(self._cookie_name(), sess["sid"]) in sent

        def _cookie_name(self):
            return "QBT_SID_{}".format(self.server.server_address[1]) if sess.get("v52") else "SID"

        def _json(self, status, body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/api/v2/torrents/info":
                if not self._authed():
                    return self._json(sess.get("expired_status", 403), {})
                sess["info_calls"] = sess.get("info_calls", 0) + 1
                return self._json(200, [sess["torrent"]])
            self._json(404, {})

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            if path == "/api/v2/auth/login":
                sess["logins"] = sess.get("logins", 0) + 1
                form = urllib.parse.parse_qs(raw.decode())
                good = (form.get("username", [""])[0] == "demo" and form.get("password", [""])[0] == "good")
                if sess.get("banned"):
                    return self._json(403, {})
                if sess.get("v52"):
                    status, body = (204, b"") if good else (401, b"")
                else:
                    status, body = 200, b"Ok." if good else b"Fails."
                self.send_response(status)
                self.send_header("Content-Type", "text/plain")
                if good:
                    sess["sid"] = secrets.token_hex(8)
                    if sess.get("clears_old_cookie"):
                        self.send_header("Set-Cookie", "SID=; Max-Age=0; path=/")
                    self.send_header("Set-Cookie", "{}={}; path=/".format(self._cookie_name(), sess["sid"]))
                if status != 204:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                return self.wfile.write(body)
            if not self._authed():
                return self._json(403, {})
            t = sess["torrent"]
            modern = path in ("/api/v2/torrents/stop", "/api/v2/torrents/start")
            legacy = path in ("/api/v2/torrents/pause", "/api/v2/torrents/resume")
            if (modern and not sess.get("modern")) or (legacy and sess.get("modern")):
                return self._json(404, {})
            if path in ("/api/v2/torrents/stop", "/api/v2/torrents/pause"):
                t["state"], t["dlspeed"] = "pausedDL", 0
                return self._json(200, "")
            if path in ("/api/v2/torrents/start", "/api/v2/torrents/resume"):
                t["state"], t["dlspeed"] = "downloading", 10
                return self._json(200, "")
            self._json(404, {})

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _qbt_sess(modern=True):
    return {"modern": modern, "torrent": {
        "hash": "a" * 40, "name": "test.iso", "state": "downloading", "progress": 0.5,
        "size": 1000, "dlspeed": 10, "upspeed": 0, "eta": 50, "downloaded": 500, "uploaded": 0,
        "ratio": 0.0, "num_seeds": 1, "num_leechs": 1, "category": ""}}


@test
def t_qbt_client():
    from mcc.qbt import Qbt, QbtError, rows as qbt_rows
    sess = _qbt_sess(modern=False)  # a pre-5.0 server: only pause/resume exist
    srv = _fake_qbt(sess)
    try:
        port = srv.server_address[1]
        try:
            Qbt("127.0.0.1", "demo", "wrong", port=port).login()
            raise AssertionError("bad password accepted")
        except QbtError as e:
            eq(e.status, 401, "wrong credentials refused")

        c = Qbt("127.0.0.1", "demo", "good", port=port)
        c.login()
        ok(sess["sid"] and c._cookie == "SID=" + sess["sid"], "the session cookie is echoed back verbatim")
        info = c.torrents_info()
        eq(len(info), 1, "one torrent")
        eq(info[0]["hash"], "a" * 40, "its hash")

        c.set_state("a" * 40, pause=True)  # stop 404s on this legacy server -> falls back to pause
        eq(sess["torrent"]["state"], "pausedDL", "paused via the legacy endpoint")
        eq(c._stop_api, False, "remembers the fallback for next time")
        c.set_state("a" * 40, pause=False)
        eq(sess["torrent"]["state"], "downloading", "resumed via the legacy endpoint")

        # the session expires server-side; the next call gets 403 and the client re-logs in once
        sess["sid"] = ""
        logins_before = sess["logins"]
        info = c.torrents_info()
        eq(len(info), 1, "transparently re-authenticated")
        ok(sess["logins"] > logins_before, "logged in again")

        qr = qbt_rows([{"hash": "b" * 40, "name": "x", "state": "downloading", "progress": 0.1, "dlspeed": 5,
                        "upspeed": 0, "eta": 8640000, "size": 10, "downloaded": 1, "uploaded": 0, "ratio": 0,
                        "num_seeds": 0, "num_leechs": 0, "category": ""}])
        eq(qr[0]["eta"], None, "the 100-day sentinel means no estimate, not 100 days")
    finally:
        srv.shutdown()


@test
def t_qbt_stop_start_modern():
    """A current (5.0+) server: stop/start work first try, no fallback needed."""
    from mcc.qbt import Qbt
    sess = _qbt_sess(modern=True)
    srv = _fake_qbt(sess)
    try:
        c = Qbt("127.0.0.1", "demo", "good", port=srv.server_address[1])
        c.login()
        c.set_state("a" * 40, pause=True)
        eq(sess["torrent"]["state"], "pausedDL", "paused via stop")
        eq(c._stop_api, True, "no fallback needed")
    finally:
        srv.shutdown()


@test
def t_qbt_v52_login_and_cookie():
    """5.2: 204 with no body is a success, and the cookie keeps whatever name the server gave it."""
    from mcc.qbt import Qbt, QbtError
    sess = dict(_qbt_sess(modern=True), v52=True)
    srv = _fake_qbt(sess)
    try:
        port = srv.server_address[1]
        c = Qbt("127.0.0.1", "demo", "good", port=port)
        c.login()
        eq(c._cookie, "QBT_SID_{}={}".format(port, sess["sid"]), "the 5.2 cookie is stored")
        eq(len(c.torrents_info()), 1, "and accepted when sent back")
        c.set_state("a" * 40, pause=True)
        eq(sess["torrent"]["state"], "pausedDL", "pause works")

        for expired in (403, 401):
            sess["sid"], sess["expired_status"] = "", expired
            before = sess["logins"]
            eq(len(c.torrents_info()), 1, "logged back in after {}".format(expired))
            eq(sess["logins"], before + 1, "exactly once")

        sess["clears_old_cookie"] = True
        c.login()
        eq(c._cookie, "QBT_SID_{}={}".format(port, sess["sid"]), "an emptied cookie is skipped")
    finally:
        srv.shutdown()


@test
def t_qbt_failed_logins():
    """Wrong password (old: 200 "Fails.", 5.2: 401) and a ban (403) are all still refused."""
    from mcc.qbt import Qbt, QbtError
    for v52, banned, want in ((False, False, 401), (True, False, 401), (False, True, 403), (True, True, 403)):
        sess = dict(_qbt_sess(), v52=v52, banned=banned)
        srv = _fake_qbt(sess)
        try:
            c = Qbt("127.0.0.1", "demo", "good" if banned else "wrong", port=srv.server_address[1])
            try:
                c.login()
                raise AssertionError("failed login accepted (v52={}, banned={})".format(v52, banned))
            except QbtError as e:
                eq(e.status, want, "refused (v52={}, banned={})".format(v52, banned))
            eq(c._cookie, "", "no cookie kept")
        finally:
            srv.shutdown()


@test
def t_qbt_sim_both_versions():
    """The demo's fake qBittorrent works with the real client in both modes."""
    from mcc.qbt import Qbt, QbtError
    for v52 in (False, True):
        srv = sim.serve(sim.make_qbt(v52=v52))
        try:
            port = srv.server_address[1]
            c = Qbt("127.0.0.1", "demo", "demo", port=port)
            c.login()
            eq(c._cookie.split("=")[0], "QBT_SID_{}".format(port) if v52 else "SID", "cookie name")
            ok(c.torrents_info(), "torrents listed")
            try:
                Qbt("127.0.0.1", "demo", "wrong", port=port).login()
                raise AssertionError("bad password accepted")
            except QbtError as e:
                eq(e.status, 401, "refused")
        finally:
            srv.shutdown()


@test
def t_qbt_hub():
    with Env(connect=False) as e:
        sess = _qbt_sess(modern=True)
        srv = _fake_qbt(sess)
        try:
            res = e.hub.connect_qbt("127.0.0.1", "demo", "good", port=srv.server_address[1])
            eq(res["count"], 1, "one torrent reported")
            eq(e.cfg.get("qbt.host"), "127.0.0.1", "host saved")
            eq(e.cfg.get("qbt.user"), "demo", "user saved (never the password)")
            with open(e.cfg.path, encoding="utf-8") as f:
                ok("good" not in f.read(), "the password never reaches disk")
            st = e.hub.status()["qbt"]
            eq((st["state"], st["count"]), ("ok", 1), "status reflects the connection")
            snap_torrents = e.hub.snapshot()["torrents"]
            eq(snap_torrents[0]["hash"], "a" * 40, "the torrent is in the snapshot")

            e.hub.set_torrents(["a" * 40], pause=True)
            ok(wait_for(lambda: e.hub.qbt_view()[0]["state"] == "pausedDL", 5), "pause reaches the view")

            e.hub.disconnect_qbt()
            eq(e.hub.status()["qbt"]["state"], "off", "disconnected")
            eq(e.hub.qbt_view(), [], "torrents cleared on disconnect")
        finally:
            srv.shutdown()


@test
def t_qbt_auth_failure_stops_polling():
    """If the password stops working, MCC must not keep hammering qBittorrent's login endpoint --
    that's how a real qBittorrent bans the address for an hour."""
    for v52 in (False, True):
        _auth_failure_stops_polling(v52)


def _auth_failure_stops_polling(v52):
    with Env(connect=False) as e:
        sess = dict(_qbt_sess(modern=True), v52=v52)
        srv = _fake_qbt(sess)
        try:
            e.hub.connect_qbt("127.0.0.1", "demo", "good", port=srv.server_address[1])
            ok(wait_for(lambda: e.hub.qbtlink.status["state"] == "ok", 5), "connected")
            sess["sid"] = ""  # the session dies, and the password the client holds no longer works either
            e.hub.qbtlink.client.password = "wrong"
            logins_before = sess["logins"]
            ok(wait_for(lambda: e.hub.status()["qbt"]["state"] == "error", 5), "the next poll sees the failure")
            time.sleep(1.5)
            logins_after = sess["logins"]
            ok(logins_after > logins_before, "it tried to log back in once")
            time.sleep(1.5)
            eq(sess["logins"], logins_after, "but gave up rather than retrying forever")
        finally:
            srv.shutdown()


@test
def t_qbt_http_api():
    with Env(connect=False) as e:
        sess = _qbt_sess(modern=True)
        srv = _fake_qbt(sess)
        httpd, _tok = make_server(e.hub, "127.0.0.1", 0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            port = httpd.server_address[1]

            def call(method, path, body=None):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                c.request(method, path, json.dumps(body) if body is not None else None,
                          {"X-MCC": "1", "Content-Type": "application/json"})
                r = c.getresponse()
                return r.status, json.loads(r.read() or b"null")

            st, v = call("POST", "/api/connect/qbt", {"qbt": {"host": "127.0.0.1", "port": srv.server_address[1],
                                                               "user": "demo", "password": "good"}})
            eq(st, 200, "connected: {}".format(v))
            eq(v["count"], 1, "one torrent")

            st, v = call("POST", "/api/torrents/pause", {"hashes": ["not-a-hash"]})
            eq(st, 400, "a bad hash is refused before it reaches qBittorrent")

            st, v = call("POST", "/api/torrents/pause", {"hashes": ["a" * 40]})
            eq(st, 200, "pause accepted")
            ok(wait_for(lambda: sess["torrent"]["state"] == "pausedDL", 5), "the fake server saw it")

            st, v = call("POST", "/api/torrents/resume", {"hashes": ["a" * 40]})
            eq(st, 200, "resume accepted")

            st, v = call("POST", "/api/disconnect", {"what": "qbt"})
            eq(st, 200, "disconnected")
            eq(e.hub.status()["qbt"]["state"], "off", "hub reflects it")
        finally:
            httpd.shutdown()
            srv.shutdown()


def _fake_plex(sess):
    """A minimal stand-in for the Plex Media Server API, enough to test mcc/plex.py: /identity
    (no token needed) and /status/sessions (needs sess["token"], as X-Plex-Token)."""
    import http.server

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _json(self, status, body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/identity":
                return self._json(200, {"MediaContainer": {"size": 0, "version": sess["version"]}})
            if path == "/status/sessions":
                if (self.headers.get("X-Plex-Token") or "") != sess["token"]:
                    return self._json(401, {"MediaContainer": {}})
                sess["session_calls"] = sess.get("session_calls", 0) + 1
                return self._json(200, {"MediaContainer": {"size": 1, "Metadata": [sess["session"]]}})
            self._json(404, {})

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _plex_sess():
    return {"version": "1.40.0.1", "token": secrets.token_hex(8), "session": {
        "sessionKey": "7", "ratingKey": "123", "title": "The Thing", "type": "movie",
        "duration": 6000000, "viewOffset": 1200000,
        "User": {"title": "yanie"},
        "Player": {"title": "Living Room", "platform": "Roku", "device": "Roku Ultra",
                   "address": "203.0.113.5", "state": "playing", "local": False, "secure": True},
        "Media": [{"bitrate": 8000, "videoResolution": "1080", "Part": [{"decision": "directplay"}]}]}}


@test
def t_plex_client():
    from mcc.plex import Plex, PlexError, rows as plex_rows
    sess = _plex_sess()
    srv = _fake_plex(sess)
    try:
        port = srv.server_address[1]
        ident = Plex("127.0.0.1", "", port=port).identity()
        eq(ident.get("version"), sess["version"], "identity needs no token")

        try:
            Plex("127.0.0.1", "wrong-token", port=port).sessions()
            raise AssertionError("bad token accepted")
        except PlexError as e:
            eq(e.status, 401, "wrong token refused")

        raw = Plex("127.0.0.1", sess["token"], port=port).sessions()
        eq(len(raw), 1, "one session")
        parsed = plex_rows(raw)
        eq(parsed[0]["user"], "yanie", "user")
        eq(parsed[0]["state"], "playing", "state")
        ok(not parsed[0]["local"], "a remote player")
        ok(not parsed[0]["transcoding"], "direct play, not transcoding")
        eq(round(parsed[0]["pct"], 2), 0.2, "20% watched")
    finally:
        srv.shutdown()


@test
def t_plex_hub():
    with Env(connect=False) as e:
        sess = _plex_sess()
        srv = _fake_plex(sess)
        try:
            res = e.hub.connect_plex("127.0.0.1", sess["token"], port=srv.server_address[1])
            eq(res["streams"], 1, "one stream reported")
            eq(e.cfg.get("plex.host"), "127.0.0.1", "host saved")
            with open(e.cfg.path, encoding="utf-8") as f:
                ok(sess["token"] not in f.read(), "the token never reaches disk")
            st = e.hub.status()["plex"]
            eq((st["state"], st["streams"], st["has_token"]), ("ok", 1, True), "status reflects the connection")
            eq(e.hub.snapshot()["plex"]["sessions"][0]["user"], "yanie", "the stream is in the snapshot")

            e.hub.disconnect_plex()
            eq(e.hub.status()["plex"]["state"], "off", "disconnected")
            eq(e.hub.plex_view(), [], "sessions cleared on disconnect")
            eq(e.cfg.get("plex.host"), "", "and the host is cleared too, so a restart doesn't bring it back")
        finally:
            srv.shutdown()


@test
def t_plexnet_status():
    """Router-side Plex connectivity -- the dst-nat rule and IP Cloud settings -- reads without any
    Plex credentials at all, which is what matters when Plex itself can't be reached."""
    with Env() as e:
        e.hub.refresh_soon("plexnet")
        net = wait_for(lambda: e.hub.plexnet_status().get("checked_at") and e.hub.plexnet_status(), 10)
        eq(net["nat"], "ok", "the simulated Plex NAT rule is found, enabled, and no host is configured to check against")
        eq(net["nat_rule"]["to_addresses"], "192.168.88.10", "forwards to the NAS")
        ok(not net["ddns_mismatch"], "no DHCP client table in sim, so no mismatch is claimed")
        eq(net["ddns_status"], "updated", "IP Cloud status")
        eq(net["bth_status"], "running", "Back to Home VPN status")
        ok(net["bth_enabled"], "back-to-home-vpn='enabled' must parse as on (it isn't RouterOS's usual true/false)")

        e.cfg.update({"plex": {"host": "192.168.88.99"}})
        e.hub.refresh_soon("plexnet")
        ok(wait_for(lambda: e.hub.plexnet_status().get("nat") == "wrong-target", 10),
           "the rule forwards somewhere other than the configured Plex host")


@test
def t_plex_connections():
    """Who's reaching the Plex port, straight from the router's connection table -- no Plex
    credentials needed, which is what matters when Plex itself is unreachable."""
    with Env() as e:
        e.cfg.update({"plex": {"host": "192.168.88.10"}})

        def remote_conns():
            e.hub.refresh_soon("conns")
            return [c for c in e.hub.snapshot()["plex"]["connections"] if not c["lan"]]

        conns = wait_for(remote_conns, 20)
        ok(conns, "a remote viewer shows up")
        ok(conns[0]["up"] > conns[0]["down"], "Plex uploads the stream to the viewer, not the other way round")


@test
def t_plex_autostart():
    """Plex reachability resumes on its own after a restart -- /identity needs no token, so unlike
    qBittorrent's password, there's nothing that needs re-entering for it to keep working."""
    sess = _plex_sess()
    srv = _fake_plex(sess)
    try:
        with Env(connect=False) as e:
            e.hub.connect_plex("127.0.0.1", sess["token"], port=srv.server_address[1])
            ok(wait_for(lambda: e.hub.status()["plex"]["state"] == "ok", 5), "connected")

            fresh = Hub(e.cfg, e.dir)  # a restart: no connect call, and the token wasn't saved
            fresh.start()
            try:
                ok(wait_for(lambda: fresh.status()["plex"]["state"] == "ok", 10),
                   "reachability resumes with no connect call at all")
                eq(fresh.plex_view(), [], "but no streams -- there was no token to resume with")
                eq(fresh.status()["plex"]["has_token"], False, "and the UI can tell why, instead of claiming nothing is playing")
            finally:
                fresh.stop()
    finally:
        srv.shutdown()


@test
def t_plex_events():
    """A connectivity change leaves a record even if nobody's watching at the time, and that record
    survives a restart -- the router's own memory log doesn't (it overwrites within minutes)."""
    with Env() as e:
        e.hub.refresh_soon("plexnet")
        # wait for the baseline note() calls themselves to land, not just for checked_at to update --
        # checked_at is set before they run, so reading it alone races the ones still in flight
        wait_for(lambda: e.hub.plex_events.list(), 10)

        e.world.single["/ip/cloud"]["status"] = "stopped"
        e.hub.refresh_soon("plexnet")
        ok(wait_for(lambda: any("stopped" in ev["text"] for ev in e.hub.plex_events.list()), 10),
           "the DDNS status change is recorded, with what changed")

        fresh = Hub(e.cfg, e.dir)  # a restart: the event log is read straight back off disk
        ok(any("stopped" in ev["text"] for ev in fresh.plex_events.list()), "the event survives it")


@test
def t_plex_http_api():
    with Env(connect=False) as e:
        sess = _plex_sess()
        srv = _fake_plex(sess)
        httpd, _tok = make_server(e.hub, "127.0.0.1", 0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            port = httpd.server_address[1]

            def call(method, path, body=None):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                c.request(method, path, json.dumps(body) if body is not None else None,
                          {"X-MCC": "1", "Content-Type": "application/json"})
                r = c.getresponse()
                return r.status, json.loads(r.read() or b"null")

            st, v = call("POST", "/api/connect/plex", {"plex": {"host": "127.0.0.1", "port": srv.server_address[1],
                                                                "token": sess["token"]}})
            eq(st, 200, "connected: {}".format(v))
            eq(v["streams"], 1, "one stream")

            st, v = call("POST", "/api/disconnect", {"what": "plex"})
            eq(st, 200, "disconnected")
            eq(e.hub.status()["plex"]["state"], "off", "hub reflects it")
        finally:
            httpd.shutdown()
            srv.shutdown()


def main(argv):
    sel = [t for t in TESTS if not argv or any(a in t.__name__ for a in argv)]
    passed = failed = 0
    t0 = time.time()
    for t in sel:
        start = time.time()
        try:
            t()
            passed += 1
            print("  [pass] {} ({:.1f}s)".format(t.__name__, time.time() - start))
        except Exception as e:
            failed += 1
            print("  [FAIL] {}: {}".format(t.__name__, e))
            if not isinstance(e, AssertionError):
                traceback.print_exc()
    print("{} passed, {} failed ({:.0f}s)".format(passed, failed, time.time() - t0))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
