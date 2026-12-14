"""Probe targets, edited from the Paths tab. Tessera writes <targets>/targets.json; the probe in WSL re-reads
it every minute. The probe runs as root and passes the host to traceroute, so entries are validated strictly
here AND again in the probe: a host that starts with '-' would otherwise be read as a command option."""
import ipaddress
import json
import os
import re
from pathlib import Path

MAX_TARGETS = 20
NAME_RE = re.compile(r"^[\w .()+&'-]{1,40}$")
LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
HOST_RE = re.compile(rf"^(?=.{{1,253}}$){LABEL}(?:\.{LABEL})*$")


def valid_host(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return bool(HOST_RE.match(h))


def validate(data) -> list[dict]:
    if not isinstance(data, list):
        raise ValueError("a list of targets is expected")
    if len(data) > MAX_TARGETS:
        raise ValueError(f"at most {MAX_TARGETS} targets")
    out, names = [], set()
    for i, t in enumerate(data, 1):
        if not isinstance(t, dict):
            raise ValueError(f"target {i}: object expected")
        name, host = str(t.get("name", "")).strip(), str(t.get("host", "")).strip().lower().rstrip(".")
        if not NAME_RE.match(name):
            raise ValueError(f"target {i}: name must be 1-40 letters, digits, spaces or .()+&'-")
        if name.lower() in names:
            raise ValueError(f"target {i}: the name '{name}' is used twice")
        if not valid_host(host):
            raise ValueError(f"target '{name}': '{host}' is not a host name or IP address")
        try:
            port = int(t.get("port", 443))
        except (TypeError, ValueError):
            raise ValueError(f"target '{name}': port must be a number") from None
        if not 1 <= port <= 65535:
            raise ValueError(f"target '{name}': port must be 1-65535")
        hops = str(t.get("hops", "icmp")).lower()
        if hops not in ("icmp", "tcp"):
            raise ValueError(f"target '{name}': hops must be icmp or tcp")
        names.add(name.lower())
        out.append({"name": name, "host": host, "port": port, "hops": hops})
    return out


def load(d: Path, fallback: Path | None = None) -> list[dict]:
    for f in (d / "targets.json", fallback):
        if f and f.is_file():
            try:
                return validate(json.loads(f.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                continue
    return []


def save(d: Path, targets: list[dict]) -> None:
    d.mkdir(parents=True, exist_ok=True)
    tmp = d / "targets.json.tmp"
    tmp.write_text(json.dumps(targets, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, d / "targets.json")
