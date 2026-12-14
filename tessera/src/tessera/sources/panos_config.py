"""Palo Alto Networks configuration (exported running-config / named snapshot XML) -> zones, security
rules, NAT, address objects, static routes, and rule-base findings.

Drop the export into the panos folder as *.xml. Secrets in the file (password hashes, keys) are never
read or shown. Panorama-pushed rules are not in a local export; use the Panorama export for those.

Findings (a security architect's first pass over a rule base):
  critical  allow any -> any (source, destination and application all "any")
  high      allow from an untrusted zone with destination any
  medium    allow without a security profile (no threat prevention on allowed traffic)
  medium    allow with application any
  medium    rule shadowed by an earlier rule (it can never match)
  low       allow rule that does not log at session end
  info      disabled rule
"""
import xml.etree.ElementTree as ET
from pathlib import Path

UNTRUST_HINTS = ("untrust", "outside", "internet", "wan", "external", "public")
FIELDS = ("from", "to", "source", "destination", "application", "service", "source-user")
MAX_BYTES = 50_000_000


def _members(e, tag: str) -> list[str]:
    node = e.find(tag)
    if node is None:
        return ["any"]
    members = [m.text.strip() for m in node.findall("member") if m.text]
    return members or ["any"]


def _text(e, path: str, default: str = "") -> str:
    v = e.findtext(path)
    return v.strip() if v else default


def _covers(a: list[str], b: list[str]) -> bool:
    return "any" in a or set(b) <= set(a)


def _children(e) -> list:
    return list(e) if e is not None else []


def _vsys_roots(root) -> list:
    out = []
    for dev in root.findall("./devices/entry"):
        out += dev.findall("./vsys/entry") or [dev]
    return out or [root]


def parse_config(xml_text: str) -> dict:
    root = ET.fromstring(xml_text)
    zones, rules, nat, addresses, routes = [], [], [], {}, []
    for scope in [root.find("shared")] + _vsys_roots(root):
        if scope is None:
            continue
        for a in scope.findall("./address/entry"):
            val = _text(a, "ip-netmask") or _text(a, "ip-range") or _text(a, "fqdn") or _text(a, "ip-wildcard")
            addresses[a.get("name", "")] = val
        for g in scope.findall("./address-group/entry"):
            addresses[g.get("name", "")] = "group: " + ", ".join(_members(g, "static"))
        for z in scope.findall("./zone/entry"):
            ifs = [m.text for m in z.findall("./network/*/member") if m.text]
            zones.append({"name": z.get("name", ""), "interfaces": ifs,
                          "type": next((c.tag for c in _children(z.find("network"))), "")})
        for r in scope.findall("./rulebase/security/rules/entry"):
            rule = {"name": r.get("name", ""), **{f: _members(r, f) for f in FIELDS},
                    "action": _text(r, "action", "allow"), "disabled": _text(r, "disabled") == "yes",
                    "log_end": _text(r, "log-end", "yes") != "no",
                    "profile": bool(r.find("./profile-setting/group/member") is not None
                                    or r.find("./profile-setting/profiles") is not None),
                    "description": _text(r, "description")[:200], "findings": []}
            rules.append(rule)
        for r in scope.findall("./rulebase/nat/rules/entry"):
            nat.append({"name": r.get("name", ""), "from": _members(r, "from"), "to": _members(r, "to"),
                        "source": _members(r, "source"), "destination": _members(r, "destination"),
                        "service": _text(r, "service", "any"),
                        "source_translation": next((c.tag for c in _children(r.find("source-translation"))), ""),
                        "destination_translation": _text(r, "destination-translation/translated-address"),
                        "disabled": _text(r, "disabled") == "yes"})
    for dev in root.findall("./devices/entry"):
        for vr in dev.findall("./network/virtual-router/entry") + dev.findall("./network/logical-router/entry/vrf/entry"):
            for s in vr.findall(".//routing-table/ip/static-route/entry"):
                routes.append({"vr": vr.get("name", ""), "name": s.get("name", ""), "dest": _text(s, "destination"),
                               "nexthop": _text(s, "nexthop/ip-address") or _text(s, "nexthop/next-vr") or "-",
                               "interface": _text(s, "interface"), "metric": _text(s, "metric", "10"),
                               "default": _text(s, "destination") in ("0.0.0.0/0", "::/0")})
    findings = analyse(rules)
    hostname = (root.findtext(".//deviceconfig/system/hostname") or "").strip()
    return {"zones": zones, "rules": rules, "nat": nat, "addresses": len(addresses), "routes": routes,
            "findings": findings, "hostname": hostname[:60], "address_objects": [{"name": k, "value": v} for k, v in addresses.items()]}


def analyse(rules: list[dict]) -> list[dict]:
    out = []

    def add(rule, severity, text):
        rule["findings"].append({"severity": severity, "text": text})
        out.append({"rule": rule["name"], "severity": severity, "text": text})

    active = []
    for r in rules:
        if r["disabled"]:
            add(r, "info", "disabled")
            continue
        allow = r["action"] == "allow"
        if allow:
            if all(x == ["any"] for x in (r["source"], r["destination"], r["application"])):
                add(r, "critical", "allows any source to any destination for any application")
            elif any(h in z.lower() for z in r["from"] for h in UNTRUST_HINTS) and r["destination"] == ["any"]:
                add(r, "high", f"allows traffic from {', '.join(r['from'])} to any destination")
            if not r["profile"]:
                add(r, "medium", "allowed traffic is not inspected (no security profile)")
            if r["application"] == ["any"] and not all(x == ["any"] for x in (r["source"], r["destination"])):
                add(r, "medium", "application any: App-ID not used")
            if not r["log_end"]:
                add(r, "low", "does not log at session end")
        for earlier in active:
            if all(_covers(earlier[f], r[f]) for f in FIELDS):
                add(r, "medium", f"shadowed by earlier rule '{earlier['name']}': it can never match")
                break
        active.append(r)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(out, key=lambda f: order[f["severity"]])


def read_configs(panos_dir: Path) -> dict | None:
    if not panos_dir.is_dir():
        return None
    files = sorted((f for f in panos_dir.glob("*.xml") if f.stat().st_size < MAX_BYTES), key=lambda f: f.stat().st_mtime)
    if not files:
        return None
    try:
        cfg = parse_config(files[-1].read_text(encoding="utf-8-sig", errors="replace"))  # newest export wins
    except ET.ParseError as e:
        return {"error": f"{files[-1].name}: not valid XML ({e})", "zones": [], "rules": [], "nat": [], "routes": [],
                "findings": [], "addresses": 0}
    cfg["file"] = files[-1].name
    return cfg
