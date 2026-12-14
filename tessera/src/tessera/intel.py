"""Threat intelligence: known-malicious domains, IPs and networks, plus CISA's Known Exploited
Vulnerabilities (KEV) list.

Two separate roles, on purpose:
- `tessera-intel` (the updater) is the ONLY component with internet access. It runs in its own
  container, downloads public feeds through the egress proxy, and writes plain files to /intel.
- Tessera (the viewer) has no internet at all. It only reads /intel, read-only.

Feeds (free, public):
  URLhaus host file      malware distribution domains          abuse.ch
  ThreatFox recent IOCs  domains and IPs used by malware       abuse.ch
  Feodo Tracker          botnet C2 IPs                         abuse.ch
  Spamhaus DROP          hijacked / criminal networks (CIDR)   spamhaus.org
  CISA KEV               CVEs exploited in the wild            cisa.gov
"""
import bisect
import ipaddress
import json
import os
import re
import sys
import time
from pathlib import Path

import httpx

INTEL_DIR = Path(os.environ.get("TESSERA_INTEL_DIR", "/intel"))
FEEDS = {
    "urlhaus": "https://urlhaus.abuse.ch/downloads/hostfile/",
    "threatfox": "https://threatfox.abuse.ch/export/json/recent/",
    "feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    "spamhaus_drop": "https://www.spamhaus.org/drop/drop_v4.json",
    "cisa_kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
}
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")
MAX_BYTES = 50_000_000
INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                              "fc00::/7")]


# ---------------------------------------------------------------- parsing (pure, testable)
def parse_urlhaus(text: str) -> set[str]:
    out = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and not line.startswith("#"):
            d = parts[1].strip().lower().rstrip(".")
            if DOMAIN_RE.match(d):
                out.add(d)
    return out


def parse_threatfox(text: str) -> tuple[set[str], set[str]]:
    domains, ips = set(), set()
    data = json.loads(text)
    rows = [r for v in data.values() for r in (v if isinstance(v, list) else [v])] if isinstance(data, dict) else data
    for r in rows:
        if not isinstance(r, dict):
            continue
        ioc, typ = str(r.get("ioc_value") or r.get("ioc") or ""), str(r.get("ioc_type", ""))
        if typ == "domain" and DOMAIN_RE.match(ioc.lower()):
            domains.add(ioc.lower())
        elif typ.startswith("ip"):
            ip = ioc.rsplit(":", 1)[0] if ioc.count(":") == 1 else ioc
            try:
                ips.add(str(ipaddress.ip_address(ip)))
            except ValueError:
                pass
    return domains, ips


def parse_ip_lines(text: str) -> set[str]:
    out = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        try:
            out.add(str(ipaddress.ip_address(line)))
        except ValueError:
            continue
    return out


def parse_drop(text: str) -> set[str]:
    out = set()
    for line in text.splitlines():
        line = line.strip()
        cidr = ""
        if line.startswith("{"):
            try:
                cidr = json.loads(line).get("cidr", "")
            except ValueError:
                continue
        elif line and not line.startswith(";"):
            cidr = line.split(";", 1)[0].strip()
        try:
            if cidr:
                out.add(str(ipaddress.ip_network(cidr, strict=False)))
        except ValueError:
            continue
    return out


def parse_kev(text: str) -> dict[str, dict]:
    data = json.loads(text)
    return {v["cveID"]: {"name": v.get("vulnerabilityName", ""), "added": v.get("dateAdded", ""),
                         "ransomware": v.get("knownRansomwareCampaignUse", "") == "Known"}
            for v in data.get("vulnerabilities", []) if v.get("cveID")}


# ---------------------------------------------------------------- updater (the only part with egress)
def update(out_dir: Path = INTEL_DIR) -> dict:
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or None
    status: dict = {}
    domains: dict[str, str] = {}
    ips: dict[str, str] = {}
    cidrs: dict[str, str] = {}
    kev: dict = {}
    with httpx.Client(timeout=60, proxy=proxy, trust_env=False, follow_redirects=True,
                      headers={"User-Agent": "tessera-intel/0.2 (personal network monitoring)"}) as c:
        for name, url in FEEDS.items():
            try:
                r = c.get(url)
                r.raise_for_status()
                if len(r.content) > MAX_BYTES:
                    raise ValueError("feed too large")
                text = r.text
                if name == "urlhaus":
                    got = parse_urlhaus(text)
                    domains.update({d: name for d in got})
                elif name == "threatfox":
                    d, i = parse_threatfox(text)
                    domains.update({x: name for x in d})
                    ips.update({x: name for x in i})
                    got = d | i
                elif name == "feodo":
                    got = parse_ip_lines(text)
                    ips.update({x: name for x in got})
                elif name == "spamhaus_drop":
                    got = parse_drop(text)
                    cidrs.update({x: name for x in got})
                else:
                    kev = parse_kev(text)
                    got = kev
                status[name] = {"ok": True, "entries": len(got)}
            except (httpx.HTTPError, ValueError, KeyError) as e:
                status[name] = {"ok": False, "error": f"{type(e).__name__}: {str(e)[:120]}"}
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = {"updated": time.time(), "feeds": status, "domains": domains, "ips": ips, "cidrs": cidrs, "kev": kev}
    tmp = out_dir / "intel.json.tmp"
    tmp.write_text(json.dumps(payload))
    if any(s["ok"] for s in status.values()):
        tmp.replace(out_dir / "intel.json")   # never replace good data with an all-failed run
    return status


def main() -> None:
    every = int(os.environ.get("TESSERA_INTEL_EVERY_HOURS", "6"))
    while True:
        status = update()
        print(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "intel": status}), flush=True)
        if "--once" in sys.argv:
            return
        time.sleep(every * 3600)


# ---------------------------------------------------------------- matching (used by the viewer)
class Intel:
    def __init__(self, data: dict | None = None):
        data = data or {}
        self.updated = data.get("updated", 0)
        self.feeds = data.get("feeds", {})
        self.domains: dict[str, str] = data.get("domains", {})
        self.ips: dict[str, str] = data.get("ips", {})
        self.kev: dict[str, dict] = data.get("kev", {})
        # CIDR lookup: sorted (start, end, source) ranges + bisect, and a per-address cache.
        # A firewall export has 100k+ addresses; a linear scan over 1000+ networks each took minutes.
        ranges = []
        for c, src in data.get("cidrs", {}).items():
            try:
                n = ipaddress.ip_network(c)
            except ValueError:
                continue
            ranges.append((int(n.network_address), int(n.broadcast_address), n.version, f"{src} {n}"))
        ranges.sort()
        self._starts = [r[0] for r in ranges]
        self._ranges = ranges
        self.nets = ranges
        self._cache: dict[str, str | None] = {}

    @classmethod
    def load(cls, path: Path) -> "Intel":
        try:
            return cls(json.loads(path.read_text()))
        except (OSError, ValueError):
            return cls()

    def domain(self, host: str) -> str | None:
        """Match the host or any parent domain (evil.example also catches cdn.evil.example)."""
        parts = host.lower().rstrip(".").split(".")
        for i in range(len(parts) - 1):
            src = self.domains.get(".".join(parts[i:]))
            if src:
                return src
        return None

    def ip(self, addr: str) -> str | None:
        if addr in self._cache:
            return self._cache[addr]
        self._cache[addr] = hit = self._lookup(addr)
        return hit

    def _lookup(self, addr: str) -> str | None:
        if addr in self.ips:
            return self.ips[addr]
        try:
            a = ipaddress.ip_address(addr)
        except ValueError:
            return None
        if a.is_loopback or a.is_link_local or any(a in n for n in INTERNAL if n.version == a.version):
            return None  # our own networks are never "malicious" by feed
        v = int(a)
        i = bisect.bisect_right(self._starts, v) - 1
        # walk back over ranges that start before v (handles nested CIDRs); stop early once far enough
        while i >= 0:
            start, end, ver, label = self._ranges[i]
            if ver == a.version and start <= v <= end:
                return label
            if v - start > 2 ** 32:
                break
            i -= 1
            if i >= 0 and self._ranges[i][1] < v and self._starts[i] < v - 2 ** 24:
                break
        return None

    def summary(self) -> dict:
        return {"updated": self.updated, "feeds": self.feeds, "domains": len(self.domains), "ips": len(self.ips),
                "cidrs": len(self.nets), "kev": len(self.kev)}
