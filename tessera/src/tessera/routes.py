"""Routing, two ways, both without extra privilege.

Containers: derived from Docker's network configuration. Every attached network gives a connected
route; a default route exists only if the container is on at least one non-internal network
(Docker gives internal networks no gateway). Reading the live table would need `docker exec`, which
Tessera's read-only Docker API deliberately does not allow; for Docker bridge networking the derived
table is the same.

Palo Alto: the text output of `show routing route` (CLI), dropped into the panos folder as routes*.txt.
"""
import ipaddress
import re
from pathlib import Path

ROUTE_ROW = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}|[0-9a-f:]+/\d{1,3})\s+(\S+)\s+(\d+)\s+(.*)$", re.I)
IFACE = re.compile(r"\b(ethernet\d+/\d+(?:\.\d+)?|ae\d+(?:\.\d+)?|tunnel(?:\.\d+)?|loopback(?:\.\d+)?|vlan(?:\.\d+)?)\b", re.I)


def container_routes(node: dict, networks: dict[str, dict]) -> dict:
    routes, default = [], None
    for i, (net, ip) in enumerate((node.get("networks") or {}).items()):
        n = networks.get(net)
        if not n:
            continue
        dev = f"eth{i}"
        for s in n["subnets"]:
            routes.append({"dest": s, "via": "connected", "dev": dev, "src": ip, "network": net})
        if not n["internal"] and default is None:
            gw = (n.get("gateways") or [None])[0]
            if not gw and n["subnets"]:
                gw = str(next(ipaddress.ip_network(n["subnets"][0], strict=False).hosts()))
            default = {"dest": "0.0.0.0/0", "via": gw, "dev": dev, "src": ip, "network": net}
    if default:
        routes.insert(0, default)
    host_net = not node.get("networks") or "host" in (node.get("networks") or {})
    return {"routes": routes, "default_route": default is not None,
            "default_via": default["network"] if default else None,
            "note": "host network: uses the Docker host's routing table" if host_net and not routes
            else "derived from Docker network configuration"}


def parse_panos_routes(text: str) -> list[dict]:
    out, vr = [], ""
    for line in text.splitlines():
        if line.upper().startswith("VIRTUAL ROUTER:"):
            vr = line.split(":", 1)[1].strip().split(" (")[0]
            continue
        m = ROUTE_ROW.match(line.strip())
        if not m:
            continue
        rest = m.group(4)
        iface = IFACE.search(rest)
        flags = rest[:iface.start()].split() if iface else rest.split()
        out.append({"vr": vr, "dest": m.group(1), "nexthop": m.group(2), "metric": int(m.group(3)),
                    "flags": " ".join(f for f in flags if len(f) <= 2), "interface": iface.group(1) if iface else "",
                    "default": m.group(1) in ("0.0.0.0/0", "::/0")})
    return out


def read_panos_routes(panos_dir: Path) -> list[dict]:
    rows: list[dict] = []
    if panos_dir.is_dir():
        for f in sorted(panos_dir.glob("routes*.txt")):
            try:
                rows += parse_panos_routes(f.read_text(encoding="utf-8-sig", errors="replace"))
            except OSError:
                continue
    return rows
