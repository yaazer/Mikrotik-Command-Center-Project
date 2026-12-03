"""VLAN analysis: which VLANs each port carries, where a VLAN stops, and what is misconfigured.

Pure functions over the snapshots `mcc/vlanconf.py` reads, plus the links between devices (which
port of one device is cabled to which port of another). Nothing here talks to a device.

VLAN membership is read per bridge port: tagged and untagged from the bridge VLAN table, untagged
also from the PVID. A port on a bridge with vlan-filtering off passes every VLAN ("transparent").
A device MCC could not read (a SwOS switch, an access point) is "unknown": a path that ends at it is
not called broken, because nobody knows what lies beyond.

Input
  devices: [{key, name, role ("router"|"switch"), host, status ("ok"|...), message, snapshot|None}]
  links:   [{id, a: {dev, port}, b: {dev, port}}]  (a device key not in `devices` is an unread device)
Output
  {"vlans": [...], "issues": [...], "devices": [...], "links": [...]}
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .util import now_iso, to_bool, to_int

PORT_TYPES = ("ether", "bond", "wlan", "wifi", "wifiwave2")
SEV_ORDER = {"error": 0, "warn": 1, "info": 2}
CARRIES = ("tagged", "untagged", "transparent")
_NUM = re.compile(r"(\d+)")


def split_list(v: Any) -> List[str]:
    if isinstance(v, list):
        return [str(x).strip() for x in v if str(x).strip()]
    return [x.strip() for x in str(v or "").split(",") if x.strip()]


def parse_vlan_ids(v: Any) -> List[int]:
    """'10,20-22' -> [10, 20, 21, 22]. Anything outside 1..4094 or unparsable is dropped."""
    out: Set[int] = set()
    for part in split_list(v):
        lo, sep, hi = part.partition("-")
        a, b = to_int(lo, -1), to_int(hi, -1) if sep else to_int(lo, -1)
        if a < 1 or b < 1:
            continue
        if a > b:
            a, b = b, a
        out.update(range(max(a, 1), min(b, 4094) + 1))
    return sorted(out)


def natural_key(s: str) -> List[Any]:
    """Sort 'ether2' before 'ether10' and 'qsfp28-1-2' before 'qsfp28-1-10'."""
    return [int(t) if t.isdigit() else t for t in _NUM.split(s or "")]


# ----------------------------------------------------------------------------------------------
# one RouterOS device
# ----------------------------------------------------------------------------------------------
class Dev:
    def __init__(self, key: str, name: str, snap: Dict[str, Any]):
        self.key = key
        self.name = name
        self.snap = snap
        self.ifaces = {row["name"]: row for row in snap.get("interfaces", []) if row.get("name")}
        self.bond_of: Dict[str, str] = {}
        for b in snap.get("bonding", []):
            for s in split_list(b.get("slaves")):
                self.bond_of[s] = b.get("name", "")
        self.bridges: Dict[str, Dict[str, Any]] = {}
        for b in snap.get("bridges", []):
            if b.get("name"):
                self.bridges[b["name"]] = {"name": b["name"], "filtering": to_bool(b.get("vlan-filtering")),
                                           "pvid": to_int(b.get("pvid"), 1), "disabled": to_bool(b.get("disabled")),
                                           "declared": False}
        self.ports: Dict[str, Dict[str, Any]] = {}
        for bp in snap.get("bridge_ports", []):
            name, br = bp.get("interface", ""), bp.get("bridge", "")
            if not name or to_bool(bp.get("disabled")):
                continue
            pvid = to_int(bp.get("pvid"), 1)
            ft = bp.get("frame-types") or "admit-all"
            m = {"bridge": br, "pvid": pvid, "frame_types": ft, "tagged": set(), "untagged": set(),
                 "filtering": self.bridges.get(br, {}).get("filtering", False)}
            if ft != "admit-only-vlan-tagged":
                m["untagged"].add(pvid)
            self.ports[name] = m
        self.declared: Set[int] = set()
        for bv in snap.get("bridge_vlans", []):
            if to_bool(bv.get("disabled")):
                continue
            ids = parse_vlan_ids(bv.get("vlan-ids"))
            br = bv.get("bridge", "")
            tagged = set(split_list(bv.get("tagged"))) | set(split_list(bv.get("current-tagged")))
            untagged = set(split_list(bv.get("untagged"))) | set(split_list(bv.get("current-untagged")))
            for name in tagged:
                if name != br and name in self.ports:
                    self.ports[name]["tagged"].update(ids)
            for name in untagged:
                if name in self.ports and name != br:
                    self.ports[name]["untagged"].update(ids)
            if not to_bool(bv.get("dynamic")):
                self.declared.update(ids)
                if br in self.bridges:
                    self.bridges[br]["declared"] = True
        for m in self.ports.values():
            m["untagged"] -= m["tagged"]

        addrs: Dict[str, List[str]] = defaultdict(list)
        for a in snap.get("addresses", []):
            if not to_bool(a.get("disabled")) and a.get("address"):
                addrs[a.get("interface", "")].append(a["address"])
        self.addresses = addrs
        pools = {p.get("name"): p.get("ranges", "") for p in snap.get("pools", [])}
        dhcp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for d in snap.get("dhcp_servers", []):
            dhcp[d.get("interface", "")].append({"name": d.get("name", ""), "pool": d.get("address-pool", ""),
                                                 "ranges": pools.get(d.get("address-pool"), ""),
                                                 "disabled": to_bool(d.get("disabled"))})
        self.l3: List[Dict[str, Any]] = []
        for v in snap.get("vlans", []):
            vid = to_int(v.get("vlan-id"), 0)
            if 1 <= vid <= 4094:
                self.l3.append({"vid": vid, "iface": v.get("name", ""), "parent": v.get("interface", ""),
                                "comment": v.get("comment", ""), "disabled": to_bool(v.get("disabled")),
                                "addresses": addrs.get(v.get("name", ""), []), "dhcp": dhcp.get(v.get("name", ""), [])})
        for br in self.bridges.values():  # an address on the bridge itself lives in the bridge's PVID
            if br["filtering"] and addrs.get(br["name"]):
                self.l3.append({"vid": br["pvid"], "iface": br["name"], "parent": br["name"], "comment": "",
                                "disabled": br["disabled"], "addresses": addrs[br["name"]],
                                "dhcp": dhcp.get(br["name"], [])})
        self.has_dhcp = any(not d["disabled"] for ds in dhcp.values() for d in ds)
        self.macs_on: Dict[str, int] = defaultdict(int)
        for h in snap.get("hosts", []):
            if to_bool(h.get("local")) or to_bool(h.get("disabled")):
                continue
            self.macs_on[h.get("on-interface", "")] += 1

    def is_port(self, name: Optional[str]) -> bool:
        return bool(name) and self.ifaces.get(name, {}).get("type") in PORT_TYPES

    def member(self, port: Optional[str]) -> Optional[Dict[str, Any]]:
        if not port:
            return None
        return self.ports.get(port) or self.ports.get(self.bond_of.get(port, ""))

    def side(self, port: Optional[str], vid: int) -> Optional[str]:
        """How `vid` crosses this port: 'tagged', 'untagged', 'transparent' (no VLAN filtering), or None."""
        m = self.member(port)
        if not m:
            return None
        if not m["filtering"]:
            return "transparent"
        if vid in m["tagged"]:
            return "tagged"
        if vid in m["untagged"]:
            return "untagged"
        return None

    def uses(self, vid: int) -> bool:
        """Does this device deliberately carry `vid`? (Every port is in VLAN 1 by default; that alone doesn't count.)"""
        if vid in self.declared or any(e["vid"] == vid and not e["disabled"] for e in self.l3):
            return True
        return vid != 1 and any(m["filtering"] and m["pvid"] == vid and m["frame_types"] != "admit-only-vlan-tagged"
                                for m in self.ports.values())

    def vids(self) -> Set[int]:
        out = set(self.declared) | {e["vid"] for e in self.l3}
        for m in self.ports.values():
            if m["filtering"]:
                out |= m["tagged"] | {v for v in m["untagged"] if v != 1}
        return out

    def mtu(self, port: Optional[str]) -> int:
        row = self.ifaces.get(port or "", {})
        return to_int(row.get("actual-mtu") or row.get("mtu"), 0)


# ----------------------------------------------------------------------------------------------
# the analysis
# ----------------------------------------------------------------------------------------------
def tell_apart(devices: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Devices left at the default identity ("MikroTik") can't be told apart on a map. Every device whose name is
    shared gets its model added, and where that is shared too, its address: "MikroTik (CRS328-24P-4S+)"."""
    out = [dict(d, name=d.get("name") or d.get("host") or d["key"]) for d in devices]
    for field in ("board", "host"):
        count: Dict[str, int] = defaultdict(int)
        for d in out:
            count[d["name"]] += 1
        for d in out:
            extra = (d.get("snapshot") or {}).get("board") if field == "board" else ""
            extra = extra or d.get(field) or ""
            if count[d["name"]] > 1 and extra:
                d["name"] = "{} ({})".format(d["name"], extra)
    return out


def analyze(devices: List[Dict[str, Any]], links_in: List[Dict[str, Any]], expected: Iterable[str] = ()) -> Dict[str, Any]:
    """`expected`: keys of issues the owner marked as intended (an issue's "key"); they are flagged and don't count."""
    expected = set(expected)
    devices = tell_apart(devices)
    nodes: Dict[str, Dict[str, Any]] = {}
    devs: Dict[str, Dev] = {}
    for i, d in enumerate(devices):
        key = d["key"]
        role = d.get("role") or ("router" if i == 0 else "switch")
        node = {"key": key, "role": role, "name": d.get("name") or d.get("host") or key, "host": d.get("host", ""),
                "status": d.get("status", "ok"), "message": d.get("message", ""), "ports": [], "l3": [],
                "bridges": [], "errors": {}}
        nodes[key] = node
        if node["status"] == "ok" and d.get("snapshot"):
            dev = Dev(key, node["name"], d["snapshot"])
            devs[key] = dev
            if dev.has_dhcp and role != "router":
                node["role"] = "router"
    # a link may name a device that wasn't read: it still gets a node, marked unknown
    for l in links_in:
        for end in ("a", "b"):
            k = l[end]["dev"]
            if k not in nodes:
                nodes[k] = {"key": k, "role": "unknown", "name": l[end].get("name") or k, "host": "",
                            "status": "unread", "message": "not read by MCC", "ports": [], "l3": [], "bridges": [],
                            "errors": {}}

    links = [_link(l, devs) for l in links_in]
    peer: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for l in links:
        if l["a"]["port"]:
            peer[(l["a"]["dev"], l["a"]["port"])] = {"dev": l["b"]["dev"], "port": l["b"]["port"], "link": l["id"]}
        if l["b"]["port"]:
            peer[(l["b"]["dev"], l["b"]["port"])] = {"dev": l["a"]["dev"], "port": l["a"]["port"], "link": l["id"]}
    for d in devs.values():
        node = nodes[d.key]
        node["ports"] = _ports(d, peer)
        node["l3"] = [dict(e) for e in sorted(d.l3, key=lambda e: e["vid"])]
        node["bridges"] = list(d.bridges.values())
        node["errors"] = dict(d.snap.get("errors", {}))

    link_ports = {(l[s]["dev"], l[s]["port"]) for l in links for s in ("a", "b") if l[s]["port"]}
    vlans, issues = _vlans(devs, nodes, links, link_ports)
    issues += _device_issues(devs, nodes, links)
    issues.sort(key=lambda i: (SEV_ORDER[i["sev"]], i.get("vlan") or 0, i["title"]))
    for n, i in enumerate(issues):
        i["id"] = "I{}".format(n + 1)
        i["key"] = "{}|{}".format(i["code"], i["title"])  # stable across refreshes, unlike the id
        i["expected"] = i["key"] in expected
    # An issue marked expected (an isolation set up on purpose) stays listed but no longer counts against its VLANs.
    worst: Dict[int, str] = {}
    for i in issues:
        if not i["expected"]:
            for v in i["vlans"]:
                if v not in worst or SEV_ORDER[i["sev"]] < SEV_ORDER[worst[v]]:
                    worst[v] = i["sev"]
    for v in vlans:
        v["status"] = worst.get(v["id"], "ok")
    return {"devices": list(nodes.values()), "links": links, "vlans": vlans, "issues": issues, "at": now_iso()}


def _link(l: Dict[str, Any], devs: Dict[str, Dev]) -> Dict[str, Any]:
    def end(e: Dict[str, Any]) -> Dict[str, Any]:
        d = devs.get(e["dev"])
        port = e.get("port") or None
        out: Dict[str, Any] = {"dev": e["dev"], "port": port, "known": d is not None, "speed": "", "mtu": 0,
                               "running": None}
        if d and port:
            row = d.ifaces.get(port, {})
            out.update(speed=d.snap.get("rates", {}).get(port, ""), mtu=d.mtu(port),
                       running=to_bool(row.get("running")) if row else None)
        return out
    ea, eb = end(l["a"]), end(l["b"])
    return {"id": l["id"], "a": ea, "b": eb, "speed": ea["speed"] or eb["speed"], "infra": ea["known"] and eb["known"]}


def _ports(d: Dev, peer: Dict[Tuple[str, str], Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    for name in sorted((n for n in d.ifaces if d.is_port(n)), key=natural_key):
        row = d.ifaces[name]
        m = d.member(name)
        out.append({
            "name": name, "type": row.get("type", ""), "comment": row.get("comment", ""),
            "running": to_bool(row.get("running")), "disabled": to_bool(row.get("disabled")),
            "speed": d.snap.get("rates", {}).get(name, ""), "mtu": d.mtu(name), "bond": d.bond_of.get(name, ""),
            "bridge": m["bridge"] if m else "", "pvid": m["pvid"] if m else None,
            "filtering": m["filtering"] if m else None, "frame_types": m["frame_types"] if m else "",
            "tagged": sorted(m["tagged"]) if m else [], "untagged": sorted(m["untagged"]) if m else [],
            "macs": d.macs_on.get(name, 0) + (d.macs_on.get(d.bond_of[name], 0) if name in d.bond_of else 0),
            "peer": peer.get((d.key, name)),
        })
    return out


def _name(nodes: Dict[str, Dict[str, Any]], key: str) -> str:
    return nodes.get(key, {}).get("name") or key


def _where(nodes: Dict[str, Dict[str, Any]], key: str, port: Optional[str]) -> str:
    return "{} {}".format(_name(nodes, key), port or "(port unknown)")


def _issue(sev: str, code: str, title: str, detail: str, devices: Iterable[str] = (), links: Iterable[str] = (),
           vlan: Optional[int] = None, vlans: Optional[List[int]] = None) -> Dict[str, Any]:
    """`vlan` is the one VLAN an issue is about (None when it is about several or none); `vlans` all of them."""
    return {"sev": sev, "code": code, "title": title, "detail": detail, "devices": sorted(set(devices)),
            "links": sorted(set(links)), "vlan": vlan, "vlans": sorted(set(vlans if vlans is not None else ([vlan] if vlan else [])))}


def _plural(ids: List[int]) -> str:
    return ("VLAN " if len(ids) == 1 else "VLANs ") + ", ".join(str(i) for i in ids)


# ----------------------------------------------------------------------------------------------
# VLAN paths
# ----------------------------------------------------------------------------------------------
def _vlans(devs: Dict[str, Dev], nodes: Dict[str, Dict[str, Any]], links: List[Dict[str, Any]],
           link_ports: Set[Tuple[str, str]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    issues: List[Dict[str, Any]] = []
    all_vids: Set[int] = set()
    for d in devs.values():
        all_vids |= d.vids()
    if not any(d.uses(1) for d in devs.values()):
        all_vids.discard(1)

    # Native (untagged) VLAN mismatches are per link, not per VLAN.
    native_bad: Dict[str, Set[int]] = {}
    for l in links:
        da, db = devs.get(l["a"]["dev"]), devs.get(l["b"]["dev"])
        if not (da and db and l["a"]["port"] and l["b"]["port"]):
            continue
        ma, mb = da.member(l["a"]["port"]), db.member(l["b"]["port"])
        if not (ma and mb and ma["filtering"] and mb["filtering"]):
            continue
        if ma["untagged"] and mb["untagged"] and ma["untagged"] != mb["untagged"]:
            native_bad[l["id"]] = ma["untagged"] | mb["untagged"]
            issues.append(_issue(
                "error", "native-mismatch", "Untagged VLAN differs across a link",
                "{} sends {} untagged; {} puts untagged frames in {}. Traffic leaks between the two VLANs."
                .format(_where(nodes, l["a"]["dev"], l["a"]["port"]), _plural(sorted(ma["untagged"])),
                        _where(nodes, l["b"]["dev"], l["b"]["port"]), _plural(sorted(mb["untagged"]))),
                [l["a"]["dev"], l["b"]["dev"]], [l["id"]]))

    out: List[Dict[str, Any]] = []
    breaks: Dict[Tuple[str, str, Optional[str]], List[int]] = defaultdict(list)   # (link, missing dev, port) -> vids
    dangling: Dict[Tuple[str, str, Optional[str], str], List[int]] = defaultdict(list)
    mismatch: Dict[str, List[int]] = defaultdict(list)
    vinfo: Dict[int, Dict[str, Any]] = {}

    for vid in sorted(all_vids):
        l3 = [dict(e, dev=d.key) for d in devs.values() for e in d.l3 if e["vid"] == vid]
        gateways = [e for e in l3 if e["dhcp"] or nodes[e["dev"]]["role"] == "router"]
        live_gw = {e["dev"] for e in gateways if not e["disabled"] and e["addresses"]}
        dev_state: Dict[str, str] = {}
        for k in nodes:
            d = devs.get(k)
            if d is None:
                dev_state[k] = "unknown"
            elif k in live_gw:
                dev_state[k] = "gateway"
            elif any(e["dev"] == k and not e["disabled"] for e in l3):
                dev_state[k] = "l3"
            elif d.uses(vid):
                dev_state[k] = "member"
            else:
                dev_state[k] = "none"

        link_state: Dict[str, str] = {}
        for l in links:
            a, b = l["a"], l["b"]
            da, db = devs.get(a["dev"]), devs.get(b["dev"])
            sa = da.side(a["port"], vid) if da else None
            sb = db.side(b["port"], vid) if db else None
            if l["id"] in native_bad and vid in native_bad[l["id"]]:
                st = "native-mismatch"
            elif not da and not db:
                st = "absent"
            elif not db or not da:
                st = "edge" if (sa or sb) else "absent"
            elif sa is None and sb is None:
                st = "absent"
            elif sa is None or sb is None:
                miss_dev, miss_port, has_dev = (a["dev"], a["port"], b["dev"]) if sa is None else (b["dev"], b["port"], a["dev"])
                if dev_state[miss_dev] in ("gateway", "l3", "member"):
                    st = "broken"
                    breaks[(l["id"], miss_dev, miss_port)].append(vid)
                else:
                    st = "dangling"
                    dangling[(l["id"], has_dev, (a["port"] if sb is None else b["port"]), miss_dev)].append(vid)
            elif "transparent" in (sa, sb):
                st = "transparent"
            elif sa == sb:
                st = sa
            else:
                st = "mismatch"
                mismatch[l["id"]].append(vid)
            link_state[l["id"]] = st
            if st == "edge":
                other = b["dev"] if da else a["dev"]
                if dev_state.get(other) == "unknown":
                    dev_state[other] = "edge"

        # Two devices cabled twice (a 10G data uplink and a 100M management cable): a VLAN the data link carries isn't
        # broken because the other cable doesn't. It only is when no cable between the two carries it.
        for l in links:
            if link_state[l["id"]] not in ("broken", "dangling"):
                continue
            pair = {l["a"]["dev"], l["b"]["dev"]}
            if any(o is not l and {o["a"]["dev"], o["b"]["dev"]} == pair and link_state[o["id"]] in CARRIES for o in links):
                link_state[l["id"]] = "absent"
                for table in (breaks, dangling):
                    for key in [k for k in table if k[0] == l["id"]]:
                        if vid in table[key]:
                            table[key].remove(vid)
                        if not table[key]:
                            del table[key]

        # reachability from the gateway(s)
        reach: Set[str] = set(live_gw)
        frontier = list(live_gw)
        while frontier:
            k = frontier.pop()
            for l in links:
                if link_state[l["id"]] not in CARRIES:
                    continue
                for s, o in (("a", "b"), ("b", "a")):
                    if l[s]["dev"] == k and l[o]["dev"] not in reach:
                        reach.add(l[o]["dev"])
                        frontier.append(l[o]["dev"])
        isolated = sorted(k for k, s in dev_state.items() if s in ("l3", "member") and live_gw and k not in reach)

        access: Dict[str, List[str]] = {}
        trunk: Dict[str, List[str]] = {}
        for d in devs.values():
            acc = [p for p in sorted(d.ports, key=natural_key)
                   if d.ports[p]["filtering"] and vid in d.ports[p]["untagged"] and (d.key, p) not in link_ports
                   and not (vid == 1 and not d.uses(1))]
            trk = [p for p in sorted(d.ports, key=natural_key) if d.ports[p]["filtering"] and vid in d.ports[p]["tagged"]]
            if acc:
                access[d.key] = acc
            if trk:
                trunk[d.key] = trk

        named = next((e for e in gateways if e["comment"]), None) or next((e for e in l3 if e["comment"]), None)
        name = (named or {}).get("comment") or (gateways[0]["iface"] if gateways else (l3[0]["iface"] if l3 else ""))
        nets: List[str] = []
        for e in (gateways or l3):
            for a in e["addresses"]:
                try:
                    net = str(ipaddress.ip_interface(a).network)
                except ValueError:
                    continue
                if net not in nets:
                    nets.append(net)
        vinfo[vid] = {"isolated": isolated, "access": access, "gateways": gateways, "l3": l3, "live_gw": live_gw}
        out.append({
            "id": vid, "name": name, "subnets": nets,
            "gateways": [{"dev": e["dev"], "iface": e["iface"], "addresses": e["addresses"], "disabled": e["disabled"]}
                         for e in gateways],
            "l3": [{"dev": e["dev"], "iface": e["iface"], "addresses": e["addresses"], "disabled": e["disabled"]} for e in l3],
            "dhcp": [dict(s, dev=e["dev"]) for e in l3 for s in e["dhcp"]],
            "devices": dev_state, "links": link_state, "access": access, "trunk": trunk, "isolated": isolated,
        })

    # -- issues from the paths -----------------------------------------------------------------
    link_by = {l["id"]: l for l in links}
    broken_devs: Dict[int, Set[str]] = defaultdict(set)
    for (lid, miss_dev, miss_port), vids in breaks.items():
        l = link_by[lid]
        other = l["b"] if l["a"]["dev"] == miss_dev and l["a"]["port"] == miss_port else l["a"]
        for v in vids:
            broken_devs[v] |= {miss_dev, other["dev"]}
        # between switches the safe advice is a trunk: untagged only where the other end really sends it untagged (a
        # port with VLAN filtering off passes everything, so it says nothing about how the VLAN is carried)
        how = "untagged" if devs[other["dev"]].side(other["port"], vids[0]) == "untagged" else "tagged"
        one = len(vids) == 1
        issues.append(_issue(
            "error", "vlan-break", "{} stop{} at {}".format(_plural(vids), "s" if one else "",
                                                          _where(nodes, miss_dev, miss_port)),
            "{} carries {} on this link, but {} on {} is not a member, so the VLAN{} end{} here. On {}, add {} to "
            "{} as {} (Bridge > VLANs).".format(
                _where(nodes, other["dev"], other["port"]), _plural(vids), miss_port or "the port",
                _name(nodes, miss_dev), "" if one else "s", "s" if one else "", _name(nodes, miss_dev),
                _plural(vids), miss_port or "the port", how),
            [miss_dev, other["dev"]], [lid], vids[0] if one else None, vids))
    for lid, vids in mismatch.items():
        l = link_by[lid]
        issues.append(_issue(
            "error", "tag-mismatch", "{} tagged on one end, untagged on the other".format(_plural(vids)),
            "{} and {} disagree on whether {} tagged. Make both ends tagged (trunk) or both untagged (access)."
            .format(_where(nodes, l["a"]["dev"], l["a"]["port"]), _where(nodes, l["b"]["dev"], l["b"]["port"]),
                    "it is" if len(vids) == 1 else "they are"),
            [l["a"]["dev"], l["b"]["dev"]], [lid], vids[0] if len(vids) == 1 else None, vids))
    for (lid, has_dev, has_port, miss_dev), vids in dangling.items():
        it = "it" if len(vids) == 1 else "them"
        issues.append(_issue(
            "info", "dangling-tag", "{} sent toward {}, which doesn't use {}".format(
                _plural(vids), _name(nodes, miss_dev), it),
            "{} tags {}; {} has no ports, gateway or VLAN entry for {}. Remove {} from this trunk, or add {} on {} "
            "if it should carry {}.".format(_where(nodes, has_dev, has_port), it, _name(nodes, miss_dev), it, it, it,
                                            _name(nodes, miss_dev), it),
            [has_dev, miss_dev], [lid], vids[0] if len(vids) == 1 else None, vids))
    for vid, info in vinfo.items():
        for k in info["isolated"]:
            if k in broken_devs[vid]:
                continue
            issues.append(_issue(
                "error", "vlan-isolated", "VLAN {} on {} can't reach its gateway".format(vid, _name(nodes, k)),
                "{} has VLAN {} configured, but no link path carries it to {}.".format(
                    _name(nodes, k), vid, ", ".join(_name(nodes, g) for g in sorted(info["live_gw"]))),
                [k] + sorted(info["live_gw"]), [], vid))
        if info["access"] and not info["live_gw"]:
            ports = "; ".join("{} {}".format(_name(nodes, k), ", ".join(p)) for k, p in info["access"].items())
            dead = [e for e in info["l3"] if e["disabled"] or not e["addresses"]]
            if dead:
                e = dead[0]
                issues.append(_issue(
                    "warn", "dead-gateway", "VLAN {} has access ports but its gateway is off".format(vid),
                    "{} on {} is {}, yet these ports still put devices in VLAN {}: {}.".format(
                        e["iface"], _name(nodes, e["dev"]), "disabled" if e["disabled"] else "without an address",
                        vid, ports),
                    list(info["access"]) + [e["dev"]], [], vid))
            elif vid != 1:
                issues.append(_issue(
                    "info", "no-gateway", "VLAN {} has access ports but no gateway".format(vid),
                    "No device has an address in VLAN {}. Fine for an isolated L2 segment; otherwise add a VLAN "
                    "interface and address on the router. Ports: {}.".format(vid, ports),
                    list(info["access"]), [], vid))
    vlan_sev: Dict[int, str] = {}
    for i in issues:
        for v in ([i["vlan"]] if i["vlan"] else []):
            if v not in vlan_sev or SEV_ORDER[i["sev"]] < SEV_ORDER[vlan_sev[v]]:
                vlan_sev[v] = i["sev"]
    for (_lid, _d, _p), vids in breaks.items():
        for v in vids:
            vlan_sev[v] = "error"
    for vids in mismatch.values():
        for v in vids:
            vlan_sev[v] = "error"
    for v in out:
        v["status"] = vlan_sev.get(v["id"], "ok")
    return out, issues


def _device_issues(devs: Dict[str, Dev], nodes: Dict[str, Dict[str, Any]],
                   links: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    issues: List[Dict[str, Any]] = []
    for k, node in nodes.items():
        if node["role"] in ("router", "switch") and node["status"] != "ok":
            issues.append(_issue("warn", "not-read", "Couldn't read {}".format(node["name"]),
                                 "{} ({}): {}".format(node["host"] or "no address", node["status"], node["message"]), [k]))
    for d in devs.values():
        for br in d.bridges.values():
            if br["declared"] and not br["filtering"]:
                issues.append(_issue(
                    "warn", "no-vlan-filtering", "VLAN filtering is off on {} {}".format(d.name, br["name"]),
                    "The bridge has a VLAN table, but with vlan-filtering=no it isn't enforced: every port passes "
                    "every VLAN. Turn it on once the table is complete (from a port that keeps management access).",
                    [d.key]))
        for iface, addrs in d.addresses.items():
            if iface in d.ports or iface in d.bond_of:
                issues.append(_issue(
                    "warn", "ip-on-bridge-port", "Address on a bridge port: {} {}".format(d.name, iface),
                    "{} is on {}, which is a port of bridge {}. Addresses belong on the bridge or a VLAN "
                    "interface; on a bridge port they behave unpredictably.".format(
                        ", ".join(addrs), iface, (d.member(iface) or {}).get("bridge", "?")),
                    [d.key]))
        for table in ("bridge_vlans", "bridge_ports"):
            if table in d.snap.get("errors", {}):
                issues.append(_issue("info", "table-unreadable", "{}: couldn't read {}".format(d.name, table),
                                     d.snap["errors"][table], [d.key]))
    for l in links:
        a, b = l["a"], l["b"]
        if a["known"] and b["known"] and a["mtu"] and b["mtu"] and a["mtu"] != b["mtu"]:
            issues.append(_issue(
                "warn", "mtu-mismatch", "MTU differs across a link: {} vs {}".format(a["mtu"], b["mtu"]),
                "{} has MTU {}, {} has {}. Large frames (jumbo, VXLAN/Geneve overlays, vSAN) are dropped one way."
                .format(_where(nodes, a["dev"], a["port"]), a["mtu"], _where(nodes, b["dev"], b["port"]), b["mtu"]),
                [a["dev"], b["dev"]], [l["id"]]))
        if a["known"] and b["known"] and a["speed"] and b["speed"] and a["speed"] != b["speed"]:
            issues.append(_issue(
                "info", "speed-mismatch", "Link speed reads differently on each end",
                "{} reports {}, {} reports {}.".format(_where(nodes, a["dev"], a["port"]), a["speed"],
                                                       _where(nodes, b["dev"], b["port"]), b["speed"]),
                [a["dev"], b["dev"]], [l["id"]]))
    return issues
