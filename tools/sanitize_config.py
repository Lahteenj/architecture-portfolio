#!/usr/bin/env python3
"""Sanitise firewall / network configs before publishing them.

Works on PAN-OS XML exports and `set` format, and on most text configs (FortiOS, Cisco, iptables,
Terraform/Bicep). Replacements are CONSISTENT: the same real value always becomes the same fake
value, so the policy logic stays readable (rule 12 still references the same address object).

What it replaces
  IPv4      private stays private (10.x), public becomes documentation space (RFC 5737, then 100.64/10).
            Host bits and prefix length are kept, so subnets and masks still make sense.
  IPv6      mapped into 2001:db8::/32 (RFC 3849).
  MAC       mapped into 00:00:5e:00:53:xx (RFC 7042 documentation range).
  Secrets   password / phash / pre-shared-key / secret / key / api-key / auth / community values,
            certificate and private key bodies -> REDACTED.
  E-mail    -> userN@example.com
  GUIDs     Azure tenant / subscription / object ids -> 00000000-0000-0000-0000-00000000000N
  Serials   PAN-OS <serial>, <hostname>, <domain> values.
  Terms     anything you list with --term (company names, site codes, domains) -> ORG1, ORG2 ...

Usage
  python sanitize_config.py running-config.xml -o public/running-config.xml --term acmebank --term hel1
  python sanitize_config.py set-commands.txt --map private/map.json     # keep the map PRIVATE

The mapping file lets you sanitise several files with the same fake values. Never commit it.
Always review the output by eye before publishing: a tool cannot know every internal name.
"""
import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

DOC_V4 = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
SECRET_TAGS = ("password", "phash", "pre-shared-key", "secret", "key", "api-key", "auth-key", "authkey",
               "community", "private-key", "passphrase", "shared-secret", "psk", "token")
BLOCK_TAGS = ("private-key", "public-key", "csr")
IDENTITY_TAGS = ("serial", "hostname", "domain", "login-banner", "contact", "location")
KEEP_V4 = {"0.0.0.0", "255.255.255.255", "127.0.0.1"}

V4 = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(/\d{1,2})?(?![\d.])")
V6 = re.compile(r"(?<![0-9A-Fa-f:])((?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}|(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[0-9A-Fa-f]{1,4})?)(?![0-9A-Fa-f:])")
MAC = re.compile(r"\b([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})\b")
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
GUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")


class Sanitiser:
    def __init__(self, terms: list[str], mapping: dict | None = None):
        m = mapping or {}
        self.net24: dict[str, str] = m.get("net24", {})
        self.v6: dict[str, str] = m.get("v6", {})
        self.mac: dict[str, str] = m.get("mac", {})
        self.email: dict[str, str] = m.get("email", {})
        self.guid: dict[str, str] = m.get("guid", {})
        self.ident: dict[str, str] = m.get("ident", {})
        self.terms: dict[str, str] = m.get("terms", {})
        for t in terms:
            self.terms.setdefault(t.lower(), f"ORG{len(self.terms) + 1}")
        self.counts: dict[str, int] = {}

    def _count(self, k: str) -> None:
        self.counts[k] = self.counts.get(k, 0) + 1

    # ---- addresses -------------------------------------------------------
    def _fake_net24(self, real: ipaddress.IPv4Network) -> str:
        key = str(real)
        if key not in self.net24:
            # private and public networks are numbered separately
            n = sum(1 for v in self.net24.values() if v.startswith("10.") == real.is_private)
            if real.is_private:
                fake = f"10.{(n // 256) % 256}.{n % 256}.0/24"
            elif n < len(DOC_V4):
                fake = str(DOC_V4[n])
            else:
                fake = f"100.{64 + (n - len(DOC_V4)) // 256 % 64}.{(n - len(DOC_V4)) % 256}.0/24"
            self.net24[key] = fake
        return self.net24[key]

    def ipv4(self, m: re.Match) -> str:
        addr, prefix = m.group(1), m.group(2) or ""
        if addr in KEEP_V4:
            return m.group(0)
        ip = ipaddress.ip_address(addr)
        if prefix and int(prefix[1:]) > 32:
            return m.group(0)
        # netmasks such as 255.255.255.0 are not addresses
        if not prefix and str(ip).startswith("255."):
            return m.group(0)
        real24 = ipaddress.ip_network(f"{addr}/24", strict=False)
        fake24 = ipaddress.ip_network(self._fake_net24(real24))
        host = int(ip) - int(real24.network_address)
        self._count("ipv4")
        return f"{ipaddress.ip_address(int(fake24.network_address) + host)}{prefix}"

    def ipv6(self, m: re.Match) -> str:
        raw = m.group(1)
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return raw
        if ip.is_loopback or ip.is_unspecified:
            return raw
        key = str(ip)
        if key not in self.v6:
            self.v6[key] = f"2001:db8:{len(self.v6) + 1:x}::1"
        self._count("ipv6")
        return self.v6[key]

    def mac_addr(self, m: re.Match) -> str:
        key = m.group(1).lower().replace("-", ":")
        if key not in self.mac:
            self.mac[key] = f"00:00:5e:00:53:{len(self.mac) % 256:02x}"
        self._count("mac")
        return self.mac[key]

    def _mapped(self, table: dict, key: str, fmt: str, kind: str) -> str:
        if key not in table:
            table[key] = fmt.format(len(table) + 1)
        self._count(kind)
        return table[key]

    def _ident(self, tag: str, value: str) -> str:
        """Same real value -> same fake value, whatever format it appears in."""
        if value not in self.ident:
            n = sum(1 for v in self.ident.values() if v.startswith(tag.upper() + "-")) + 1
            self.ident[value] = f"{tag.upper()}-{n}"
        self._count("identity")
        return self.ident[value]

    # ---- main --------------------------------------------------------------
    def run(self, text: str) -> str:
        # 1. Multi-line secret blocks (certificates, keys) in XML or PEM
        text = re.sub(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", lambda m: (self._count("pem"), "REDACTED-PEM")[1],
                      text, flags=re.S)
        for tag in BLOCK_TAGS:
            text = re.sub(rf"(<{tag}>)(.*?)(</{tag}>)", lambda m: (self._count("secret"), m.group(1) + "REDACTED" + m.group(3))[1],
                          text, flags=re.S)
        # 2. XML secret and identity elements
        for tag in SECRET_TAGS:
            text = re.sub(rf"(<{tag}>)([^<]+)(</{tag}>)", lambda m: (self._count("secret"), m.group(1) + "REDACTED" + m.group(3))[1], text)
        for tag in IDENTITY_TAGS:
            text = re.sub(rf"(<{tag}>)([^<]+)(</{tag}>)",
                          lambda m, t=tag: m.group(1) + self._ident(t, m.group(2)) + m.group(3), text)
        # 3. set / CLI format:  ... password <value>  |  ... pre-shared-key "<value>"
        secret_kw = "|".join(re.escape(t) for t in SECRET_TAGS)
        text = re.sub(rf"(?im)((?:\b(?:{secret_kw})\b\s+)+)(\"[^\"]*\"|'[^']*'|\S+)",
                      lambda m: (self._count("secret"), m.group(1) + "REDACTED")[1], text)
        id_kw = "|".join(IDENTITY_TAGS)
        text = re.sub(rf"(?im)(\bset\s+deviceconfig\s+system\s+({id_kw})\s+)(\"[^\"]*\"|\S+)",
                      lambda m: m.group(1) + self._ident(m.group(2), m.group(3).strip('"')), text)
        # 4. Organisation terms (case-insensitive, also inside longer names: hel1-fw01 -> ORG2-fw01)
        for real, fake in sorted(self.terms.items(), key=lambda kv: -len(kv[0])):
            text, n = re.subn(re.escape(real), fake, text, flags=re.I)
            self.counts["term"] = self.counts.get("term", 0) + n
        # 5. Structured identifiers
        text = EMAIL.sub(lambda m: self._mapped(self.email, m.group(0).lower(), "user{}@example.com", "email"), text)
        text = GUID.sub(lambda m: self._mapped(self.guid, m.group(0).lower(), "00000000-0000-0000-0000-{:012d}", "guid"), text)
        text = MAC.sub(self.mac_addr, text)
        text = V4.sub(self.ipv4, text)
        text = V6.sub(self.ipv6, text)
        return text

    def mapping(self) -> dict:
        return {"net24": self.net24, "v6": self.v6, "mac": self.mac, "email": self.email,
                "guid": self.guid, "ident": self.ident, "terms": self.terms}


def main() -> None:
    p = argparse.ArgumentParser(description="Sanitise configs for publishing (consistent fake values).")
    p.add_argument("input", type=Path)
    p.add_argument("-o", "--output", type=Path, help="output file (default: stdout)")
    p.add_argument("--term", action="append", default=[], help="organisation term to replace (repeatable)")
    p.add_argument("--map", type=Path, help="JSON mapping file to reuse and update. KEEP PRIVATE.")
    a = p.parse_args()

    mapping = json.loads(a.map.read_text()) if a.map and a.map.exists() else None
    s = Sanitiser(a.term, mapping)
    out = s.run(a.input.read_text(encoding="utf-8", errors="replace"))
    if a.output:
        a.output.parent.mkdir(parents=True, exist_ok=True)
        a.output.write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)
    if a.map:
        a.map.parent.mkdir(parents=True, exist_ok=True)
        a.map.write_text(json.dumps(s.mapping(), indent=1))
    print("replaced: " + ", ".join(f"{k}={v}" for k, v in sorted(s.counts.items())) or "nothing", file=sys.stderr)
    print("Review the output by eye before publishing.", file=sys.stderr)


if __name__ == "__main__":
    main()
