"""Which port of which device is cabled to which: exact, from the devices' own neighbor tables.

Every RouterOS device lists what it hears on each port (MNDP / LLDP: /ip/neighbor), with the sender's own port
name. When two devices name each other's ports, that is the cable. This replaces guessing from MAC tables, which
confuses a switch's management port with its uplink (a switch has a MAC per port).

Two things to know about discovery:
  * MNDP is a broadcast, so a bridge forwards it and a device hears neighbors several hops away as if they were
    next door. A sighting is dropped when a device in between proves it: Y hears D on one port and X on another.
  * A switch can be cabled to the same neighbor twice (a 10G data uplink and a 100M management cable). Both are
    links; they are listed separately.

Pure functions: nothing here talks to a device.

Input
  devices:   [{key, name, host, macs: set of MACs, ports: {name: {comment, speed, running, mtu}}}]
  neighbors: {device key: [/ip/neighbor rows]}
Output
  {"links": [{id, a, b, speed, evidence}], "endpoints": [...], "notes": [...]}
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

Obs = Tuple[Optional[str], Optional[str]]  # (this device's port, the neighbor's port as it named it)


def norm_mac(v: Any) -> str:
    h = re.sub(r"[^0-9a-fA-F]", "", str(v or ""))
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)).upper() if len(h) == 12 else ""


def is_mikrotik(n: Dict[str, Any]) -> bool:
    text = "{} {}".format(n.get("platform", ""), n.get("system-description", "")).lower()
    return "mikrotik" in text or "routeros" in text or "swos" in text


def _port_from(ports: Dict[str, Any], text: Any) -> Optional[str]:
    """The physical port in a neighbor 'interface' value like 'sfp-sfpplus3,br-core' or 'br-core/ether2'."""
    for tok in re.split(r"[,/]", str(text or "")):
        tok = tok.strip()
        if tok in ports:
            return tok
    return None


def _compat(x: Optional[str], y: Optional[str]) -> bool:
    return x is None or y is None or x == y


def _dedupe(obs: Iterable[Obs]) -> List[Obs]:
    """Drop an observation another one says more precisely: (None, 'x') when ('p', 'x') is known."""
    items = sorted(set(obs), key=lambda t: (t[0] is None, t[1] is None, t[0] or "", t[1] or ""))
    out: List[Obs] = []
    for t in items:
        if any(all(x is None or x == y for x, y in zip(t, o)) for o in out):
            continue
        out.append(t)
    return out


def build(devices: List[Dict[str, Any]], neighbors: Dict[str, List[Dict[str, Any]]]) -> Dict[str, Any]:
    dev = {d["key"]: d for d in devices}
    mac_index: Dict[str, str] = {}
    for d in devices:
        for m in d.get("macs") or ():
            if norm_mac(m):
                mac_index.setdefault(norm_mac(m), d["key"])
    ip_index = {d["host"]: d["key"] for d in devices if d.get("host")}

    endpoints: Dict[str, Dict[str, Any]] = {}
    obs: Dict[str, Dict[str, Set[Obs]]] = defaultdict(lambda: defaultdict(set))
    for a in devices:
        ak = a["key"]
        for n in neighbors.get(ak) or []:
            mac = norm_mac(n.get("mac-address"))
            ident = str(n.get("identity") or "")
            rkey = mac_index.get(mac) if mac else None
            if rkey is None and n.get("address") and n["address"] in ip_index:
                rkey = ip_index[n["address"]]
            if rkey == ak:
                continue
            local = _port_from(a.get("ports") or {}, n.get("interface"))
            raw = str(n.get("interface-name") or "")
            if rkey is not None:
                remote = _port_from(dev[rkey].get("ports") or {}, raw) or None
                obs[ak][rkey].add((local, remote))
                continue
            # not a device MCC reads: an end device (an ESXi host, an access point...) or an unmanaged switch
            ek = "ep:" + (ident if ident and not is_mikrotik(n) else mac or ident or "unknown")
            ep = endpoints.setdefault(ek, {
                "key": ek, "name": ident or mac, "mac": mac, "ip": str(n.get("address") or ""),
                "platform": str(n.get("platform") or ""), "board": str(n.get("board") or ""),
                "description": str(n.get("system-description") or ""), "mikrotik": is_mikrotik(n), "attached": []})
            if not ep["ip"] and n.get("address"):
                ep["ip"] = str(n["address"])
            att = {"dev": ak, "port": local, "remote_port": raw.strip() or None}  # LLDP text, whole: "ConnectX-4 Lx, 25G/10G/1G SFP"
            if att not in ep["attached"]:
                ep["attached"].append(att)

    seen_on: Dict[str, Dict[str, Set[str]]] = {
        a: {b: {p for p, _ in s if p} for b, s in m.items()} for a, m in obs.items()}

    def between(a: str, p: Optional[str], x: str) -> bool:
        """Is some other managed device Y between a (on a's port p) and x?"""
        for y in dev:
            if y in (a, x):
                continue
            behind = seen_on.get(a, {}).get(y, set())
            if not (p in behind if p else y in obs.get(a, {})):
                continue
            ya, yx = seen_on.get(y, {}).get(a, set()), seen_on.get(y, {}).get(x, set())
            if ya and yx and ya.isdisjoint(yx):
                return True
        return False

    pruned: Dict[str, Dict[str, List[Obs]]] = defaultdict(dict)
    for a, m in obs.items():
        for x, s in m.items():
            keep = [o for o in _dedupe(s) if not between(a, o[0], x)]
            if keep:
                pruned[a][x] = keep

    links: List[Dict[str, Any]] = []
    pairs = sorted({tuple(sorted((a, x))) for a, m in pruned.items() for x in m})
    for a, b in pairs:
        a_obs, b_obs = list(pruned.get(a, {}).get(b, [])), list(pruned.get(b, {}).get(a, []))
        used: Set[int] = set()
        found: List[Tuple[Optional[str], Optional[str], str]] = []
        for p, qc in a_obs:
            j = next((j for j, (q, pc) in enumerate(b_obs) if j not in used and _compat(qc, q) and _compat(pc, p)), None)
            if j is None:
                found.append((p, qc, "seen from {} only".format(dev[a]["name"])))
            else:
                used.add(j)
                q, pc = b_obs[j]
                found.append((p or pc, q or qc, "both ends agree"))
        for j, (q, pc) in enumerate(b_obs):
            if j not in used:
                found.append((pc, q, "seen from {} only".format(dev[b]["name"])))
        done: Set[Tuple[Optional[str], Optional[str]]] = set()
        for p, q, why in found:
            if (p, q) in done:
                continue
            done.add((p, q))
            links.append(_link(len(links) + 1, a, p, b, q, dev, why))

    # a port only has one cable: a one-sided sighting that a both-ends link already covers is dropped
    both = {(l["a"]["dev"], l["a"]["port"]) for l in links if l["evidence"] == "both ends agree"} | \
           {(l["b"]["dev"], l["b"]["port"]) for l in links if l["evidence"] == "both ends agree"}
    links = [l for l in links if l["evidence"] == "both ends agree"
             or not ((l["a"]["dev"], l["a"]["port"]) in both or (l["b"]["dev"], l["b"]["port"]) in both)]
    for n, l in enumerate(links):
        l["id"] = "L{}".format(n + 1)
    # An end device that sends no name (a NIC's own LLDP agent) is called by the label set on the switch port it is
    # plugged into ("R740 - Link A"); its model, when it says one, is kept as the description.
    for ep in endpoints.values():
        if ep["name"] == ep["mac"] or not ep["name"]:
            label = next((dev[a["dev"]]["ports"].get(a["port"] or "", {}).get("comment", "") for a in ep["attached"]
                          if dev.get(a["dev"])), "")
            ep["label"] = label
            ep["name"] = label or ep["mac"] or ep["name"]
        else:
            ep["label"] = ""
        if not ep["description"]:
            ep["description"] = next((a["remote_port"] for a in ep["attached"] if a["remote_port"] and not a["remote_port"].startswith(("eth", "vmnic"))), "") or ""

    notes: List[str] = []
    # a device missing from `neighbors` has no neighbor protocol to ask (SwOS); one present but empty was asked and said nothing
    silent = [d["name"] for d in devices if d["key"] in neighbors and not neighbors[d["key"]]]
    if silent:
        notes.append("No neighbor table from {}: its cables can't be read. Check that neighbor discovery is on and the "
                     "account may read /ip/neighbor.".format(", ".join(silent)))
    return {"links": links, "endpoints": sorted(endpoints.values(), key=lambda e: e["name"].lower()), "notes": notes}


def _link(n: int, a: str, p: Optional[str], b: str, q: Optional[str], dev: Dict[str, Dict[str, Any]],
          why: str) -> Dict[str, Any]:
    def end(key: str, port: Optional[str]) -> Dict[str, Any]:
        info = (dev[key].get("ports") or {}).get(port or "", {})
        return {"dev": key, "port": port, "comment": info.get("comment", ""), "speed": info.get("speed", ""),
                "running": info.get("running"), "mtu": info.get("mtu", 0)}
    ea, eb = end(a, p), end(b, q)
    return {"id": "L{}".format(n), "a": ea, "b": eb, "speed": ea["speed"] or eb["speed"], "evidence": why}
