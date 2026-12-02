"""Read a RouterOS device's VLAN configuration: the tables a VLAN analysis needs.

Read-only (GET only). Identity, resource and the interface table are required: a refusal there is
the device saying no to us. Every other table is optional: a missing package, an older build or a
restricted user leaves that table empty and is noted in `errors`; it never fails the read.

The result is a plain snapshot (lists of the router's own rows, keyed by table name) so the analysis
can be written and tested without a device. Nothing here interprets the rows.
"""

from __future__ import annotations

from typing import Any, Dict, List

from .routeros import RouterOS, RouterOSError
from .util import now_iso, to_bool

# key, path, .proplist
TABLES = [
    ("interfaces", "/interface", ".id,name,default-name,type,mtu,actual-mtu,l2mtu,running,disabled,mac-address,comment"),
    ("bonding", "/interface/bonding", "name,slaves,mode,disabled"),
    ("bridges", "/interface/bridge", "name,vlan-filtering,pvid,disabled,mac-address,comment"),
    ("bridge_ports", "/interface/bridge/port",
     "interface,bridge,pvid,frame-types,ingress-filtering,disabled,inactive,comment"),
    ("bridge_vlans", "/interface/bridge/vlan",
     "bridge,vlan-ids,tagged,untagged,current-tagged,current-untagged,disabled,dynamic,comment"),
    ("vlans", "/interface/vlan", "name,vlan-id,interface,disabled,comment,mtu,running"),
    ("addresses", "/ip/address", "address,network,interface,disabled,invalid,dynamic"),
    ("dhcp_servers", "/ip/dhcp-server", "name,interface,address-pool,disabled"),
    ("pools", "/ip/pool", "name,ranges"),
    ("hosts", "/interface/bridge/host", "mac-address,on-interface,bridge,vid,local,disabled"),
    ("neighbors", "/ip/neighbor",
     "interface,address,address6,mac-address,identity,platform,board,version,interface-name,system-caps,"
     "system-description,discovered-by"),
]


def _read(ros: RouterOS, path: str, props: str) -> List[Dict[str, Any]]:
    try:
        return ros.get_list(path, {".proplist": props})
    except RouterOSError as e:
        if e.status == 400:  # an older build that rejects a property name: ask for everything
            return ros.get_list(path)
        raise


def collect(ros: RouterOS) -> Dict[str, Any]:
    """One device's VLAN configuration as a snapshot. Raises RouterOSError if the device refuses us
    (a 401, or the interface table itself failing)."""
    ident = ros.get("/system/identity") or {}
    res = ros.get("/system/resource") or {}
    snap: Dict[str, Any] = {
        "identity": str(ident.get("name") or ""),
        "board": str(res.get("board-name") or ""),
        "version": str(res.get("version") or "").split(" ")[0],
        "at": now_iso(),
        "errors": {},
    }
    for key, path, props in TABLES:
        try:
            snap[key] = _read(ros, path, props)
        except RouterOSError as e:
            if e.status == 401 or key == "interfaces":
                raise
            snap[key] = []
            snap["errors"][key] = str(e)
    snap["rates"] = _rates(ros, snap["interfaces"], snap["errors"])
    return snap


def _rates(ros: RouterOS, interfaces: List[Dict[str, Any]], errors: Dict[str, str]) -> Dict[str, str]:
    """Link rate per running Ethernet port ('10G', '1G', ...). Blank where the device won't say."""
    from .rosswitch import rate_label
    names = [r.get("name") for r in interfaces
             if r.get("type") == "ether" and to_bool(r.get("running")) and not to_bool(r.get("disabled"))]
    if not names:
        return {}
    try:
        out = ros.command("/interface/ethernet/monitor", {"numbers": ",".join(names), "once": "true"})
    except RouterOSError as e:
        errors["rates"] = str(e)  # restricted users / older builds: speeds just stay blank
        return {}
    rows = out if isinstance(out, list) else [out] if isinstance(out, dict) else []
    return {r["name"]: rate_label(r.get("rate")) for r in rows if isinstance(r, dict) and r.get("name")}
