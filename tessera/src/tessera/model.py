"""Builds one snapshot: zones, nodes with tags, aggregated flows with policy verdicts, and events.

Everything here is pure functions over inventory + log records, so it is easy to test.
"""
import ipaddress
import re
import time
from collections import defaultdict

import yaml

from tessera import routes as routing
from tessera.intel import INTERNAL
from tessera import onboarding as ob
from tessera.sources import trivy
from tessera.sources.paths import path_events

INTERNET, HOST = "internet", "host"
SEVERITY = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


# ---------------------------------------------------------------- tags
def load_rules(text: str) -> dict:
    data = yaml.safe_load(text) or {}
    for key in ("name_rules", "image_rules", "traffic_rules"):
        data.setdefault(key, [])
        if not isinstance(data[key], list):
            raise ValueError(f"{key} must be a list")
    for r in data["name_rules"] + data["image_rules"]:
        re.compile(str(r["match"]))
        if not isinstance(r.get("tags"), list):
            raise ValueError(f"rule {r.get('match')}: tags must be a list")
    return data


def static_tags(node: dict, rules: dict) -> list[dict]:
    """[{tag, source, detail}] from name, image, label and zone."""
    out: list[dict] = []

    def add(tag: str, source: str, detail: str) -> None:
        if tag and tag not in {t["tag"] for t in out}:
            out.append({"tag": tag, "source": source, "detail": detail})

    for r in rules["name_rules"]:
        if re.search(str(r["match"]), node["name"], re.I):
            for t in r["tags"]:
                add(str(t), "name", f"name matches /{r['match']}/")
    for r in rules["image_rules"]:
        if re.search(str(r["match"]), node.get("image", ""), re.I):
            for t in r["tags"]:
                add(str(t), "image", f"image matches /{r['match']}/")
    for t in str((node.get("labels") or {}).get("tessera.tags", "")).split(","):
        add(t.strip(), "label", "Docker label tessera.tags")
    for z in node.get("zones", []):
        add(f"zone:{z}", "zone", f"on network {z}")
    if len(node.get("zones", [])) > 1:
        add("boundary", "zone", "joins several networks")
    return out


def traffic_tags(node_id: str, edges: list[dict], tags_of: dict, rules: dict) -> list[dict]:
    out_edges = [e for e in edges if e["src"] == node_id]
    in_edges = [e for e in edges if e["dst"] == node_id]
    started = sum(e["count"] for e in out_edges)
    failed = sum(e["failed"] for e in out_edges)
    found: list[dict] = []
    for r in rules["traffic_rules"]:
        w, tag = r.get("when") or {}, str(r.get("tag", ""))
        if w.get("unless") and w["unless"] in tags_of.get(node_id, ()):
            continue
        hit = None
        if "talks_to" in w:
            hit = next((e for e in out_edges if w["talks_to"] in tags_of.get(e["dst"], ())), None)
            detail = f"talks to {w['talks_to']}"
        elif "reached_by" in w:
            hit = next((e for e in in_edges if w["reached_by"] in tags_of.get(e["src"], ())), None)
            detail = f"reached by {w['reached_by']}"
        elif "port" in w:
            hit = next((e for e in out_edges if e["dport"] == int(w["port"])), None)
            detail = f"connects to port {w['port']}"
        elif "failed_ratio_over" in w:
            ratio = failed / started if started else 0
            hit = {"count": failed} if started >= 5 and ratio > float(w["failed_ratio_over"]) else None
            detail = f"{failed}/{started} connections failed"
        else:
            continue
        if hit and tag and tag not in {t["tag"] for t in found}:
            found.append({"tag": tag, "source": "traffic", "detail": detail})
    return found


# ---------------------------------------------------------------- policy
def load_policy(text: str) -> dict:
    data = yaml.safe_load(text) or {}
    rules = data.get("rules") or []
    if not isinstance(rules, list):
        raise ValueError("rules must be a list")
    for i, r in enumerate(rules):
        if not isinstance(r, dict) or "from" not in r or "to" not in r:
            raise ValueError(f"rule {i + 1}: needs 'from' and 'to'")
        ports = r.get("ports", "*")
        if ports != "*" and not (isinstance(ports, list) and all(isinstance(p, int) for p in ports)):
            raise ValueError(f"rule {i + 1}: ports must be a list of numbers or \"*\"")
    data["rules"] = rules
    data.setdefault("mode", "observe")
    return data


def _matches(selector: str, node: dict) -> bool:
    s = str(selector)
    if s == "*":
        return True
    if s in (INTERNET, HOST):
        return node["id"] == s
    if s.startswith("name:"):
        return node["name"] == s[5:]
    if s.startswith("zone:"):
        return s in node["tag_names"]
    if s.startswith("tag:"):
        s = s[4:]
    return s in node["tag_names"]


def verdict(edge: dict, nodes: dict, policy: dict) -> tuple[str, str]:
    if not policy["rules"]:
        return "unknown", ""
    src, dst = nodes.get(edge["src"]), nodes.get(edge["dst"])
    if not src or not dst:
        return "unknown", ""
    for r in policy["rules"]:
        ports = r.get("ports", "*")
        if _matches(r["from"], src) and _matches(r["to"], dst) and (ports == "*" or edge["dport"] in ports):
            return "allowed", str(r.get("name", f"{r['from']} -> {r['to']}"))
    return "violation", ""


def propose_policy(edges: list[dict], nodes: dict) -> str:
    """Minimal role-to-role allow list that would permit exactly what was observed."""
    pairs: dict[tuple[str, str], set[int]] = defaultdict(set)
    for e in edges:
        if e.get("kind") == "perimeter" or e["failed"] == e["count"]:
            continue  # never succeeded (or not a container flow): do not bless it
        src, dst = nodes.get(e["src"]), nodes.get(e["dst"])
        if src and dst:
            pairs[(src["role"], dst["role"])].add(e["dport"])
    q = lambda s: s if re.fullmatch(r"[A-Za-z0-9_.:-]+", s) else '"' + s.replace('"', "") + '"'
    lines = [f"  - {{name: {q(a + '-to-' + b)}, from: {q(a)}, to: {q(b)}, ports: [{', '.join(map(str, sorted(p)))}]}}"
             for (a, b), p in sorted(pairs.items())]
    head = ("# Proposed from observed traffic. Review every line: observed is not the same as intended.\n"
            "# Roles are each container's first name-rule tag (or its name).\n")
    text = head + "mode: observe\nrules:\n" + ("\n".join(lines) if lines else "  []") + "\n"
    load_policy(text)  # must round-trip
    return text


# ---------------------------------------------------------------- snapshot
def build(inv, zeek: list[dict], squid: list[dict], panos: list[dict], rules: dict, policy: dict,
          hours: int, intel=None, vulns: dict | None = None, fw_routes: list | None = None,
          fw_config: dict | None = None, registry: dict | None = None, azure: list | None = None,
          catalog: list | None = None, assess_fn=None, host_lan_ip: str = "", paths: dict | None = None) -> dict:
    gateways = inv.gateway_ips()
    nodes: dict[str, dict] = {}
    ip_to_node: dict[str, str] = {}

    known_nets = {n["name"] for n in inv.networks}

    def node_for_container(c: dict, ephemeral: bool = False) -> str:
        labels = c.get("labels", {}) or {}
        nid = labels.get(NAME_LABEL) or c["name"]          # instances sharing a tessera.name merge into one node
        if nid not in nodes:
            zones = [z for z in c.get("networks", {}) if z in known_nets]
            unnamed = is_docker_generated(c["name"], labels)
            nodes[nid] = {"id": nid, "name": display_name(c["name"], c.get("image", ""), labels), "unnamed": unnamed,
                          "docker_name": c["name"], "image": c.get("image", ""), "state": c.get("state", ""),
                          "status": c.get("status", ""), "labels": c.get("labels", {}),
                          "networks": c.get("networks", {}), "zones": zones, "ports": c.get("ports", []),
                          "project": c.get("project", ""), "ephemeral": ephemeral, "kind": "container"}
        return nid

    for c in inv.containers:
        nid = node_for_container(c)
        for ip in c["networks"].values():
            if ip:
                ip_to_node.setdefault(ip, nid)

    def resolve(ip: str) -> str:
        if ip in ip_to_node:
            return ip_to_node[ip]
        if ip in gateways:
            nodes.setdefault(HOST, {"id": HOST, "name": "Docker host", "kind": "special", "zones": [],
                                    "image": "", "networks": {}, "labels": {}})
            return HOST
        net = inv.network_of(ip)
        if net is not None:
            hist = inv.ip_history.get(ip)
            name = hist["name"] if hist else f"unknown {ip}"
            image = hist["image"] if hist else ""
            nid = node_for_container({"name": name, "image": image, "networks": {net["name"]: ip},
                                      "labels": (hist or {}).get("labels", {}),
                                      "state": "exited" if hist else "unknown"}, ephemeral=True)
            ip_to_node[ip] = nid
            return nid
        try:
            a = ipaddress.ip_address(ip)
            if a.is_loopback or a.is_link_local or any(a in n for n in INTERNAL if n.version == a.version):
                nid = f"lan {ip}"
                nodes.setdefault(nid, {"id": nid, "name": ip, "kind": "lan", "zones": [], "image": "",
                                       "networks": {}, "labels": {}})
                return nid
        except ValueError:
            pass
        nodes.setdefault(INTERNET, {"id": INTERNET, "name": "Internet", "kind": "special", "zones": [],
                                    "image": "", "networks": {}, "labels": {}})
        return INTERNET

    # flows -> edges
    agg: dict[tuple, dict] = {}
    for f in zeek:
        s, d = resolve(f["src"]), resolve(f["dst"])
        key = (s, d, f["dport"], f["proto"])
        e = agg.setdefault(key, {"src": s, "dst": d, "dport": f["dport"], "proto": f["proto"], "count": 0,
                                 "failed": 0, "bytes": 0, "services": set(), "first": f["ts"], "last": f["ts"],
                                 "sensors": set(), "peers": set()})
        e["count"] += 1
        e["failed"] += int(f["failed"])
        e["bytes"] += f["bytes"]
        if f["service"]:
            e["services"].update(f["service"].split(","))
        e["sensors"].add(f["sensor"])
        if d == INTERNET and len(e["peers"]) < 200:
            e["peers"].add(f["dst"])
        e["first"], e["last"] = min(e["first"], f["ts"]), max(e["last"], f["ts"])
    edges = []
    for e in agg.values():
        e["services"], e["sensors"], e["peers"] = sorted(e["services"]), sorted(e["sensors"]), sorted(e["peers"])
        e["id"] = f"{e['src']}>{e['dst']}:{e['dport']}/{e['proto']}"
        edges.append(e)

    # make sure every container node is resolved before tagging
    for s in squid:
        resolve(s["client"])

    # tags: static first, then traffic (which looks at peers' static tags)
    for n in nodes.values():
        n["tags"] = static_tags(n, rules) if n["kind"] == "container" else [{"tag": n["id"], "source": "zone",
                                                                             "detail": "special node"}]
        if n.get("ephemeral"):
            n["tags"].append({"tag": "ephemeral", "source": "zone", "detail": "container no longer running"})
    reg = registry or {"approved": [], "rejected": [], "exists": False}
    for n in nodes.values():
        if n["kind"] != "container":
            continue
        n["workload_key"] = ob.workload_key(n)
        n["onboarding"], entry = ob.status(reg, n["workload_key"])
        if entry and n["onboarding"] == "approved":
            n["owner"], n["approved_role"] = entry.get("owner", ""), entry.get("role", "")
            for t in entry.get("tags", []):
                if t not in {x["tag"] for x in n["tags"]}:
                    n["tags"].append({"tag": t, "source": "approved", "detail": f"approved by {entry.get('owner', '?')} {entry.get('approved', '')}"})
    static = {nid: {t["tag"] for t in n["tags"]} for nid, n in nodes.items()}
    for nid, n in nodes.items():
        if n["kind"] == "container":
            n["tags"] += [t for t in traffic_tags(nid, edges, static, rules) if t["tag"] not in static[nid]]
    for n in nodes.values():
        n["tag_names"] = [t["tag"] for t in n["tags"]]
        first = n.get("approved_role") or next((t["tag"] for t in n["tags"] if t["source"] in ("name", "image", "label")), None)
        n["role"] = first or (n["id"] if n["kind"] == "special" else n["name"])
        n["parent"] = _parent_zone(n, inv)

    # verdicts
    for e in edges:
        e["verdict"], e["rule"] = verdict(e, nodes, policy)

    # egress domains per node (Squid)
    domains: dict[str, dict] = defaultdict(lambda: defaultdict(lambda: {"allowed": 0, "denied": 0}))
    for s in squid:
        nid = resolve(s["client"])
        domains[nid][s["host"]]["denied" if s["denied"] else "allowed"] += 1
    for nid, d in domains.items():
        if nid in nodes:
            nodes[nid]["egress"] = sorted(({"host": h, **v} for h, v in d.items()),
                                          key=lambda x: -(x["allowed"] + x["denied"]))

    noise = [p for p in panos if is_inbound_noise(p)]          # blocked internet -> firewall: its own category
    signal = [p for p in panos if not is_inbound_noise(p)] if noise else panos
    _perimeter(nodes, edges, signal, fw_config, host_lan_ip)
    _identify_stale(nodes, edges)
    events = _events(edges, nodes, squid, signal, resolve) + path_events(paths)
    events += _unmonitored(inv, nodes, zeek)
    for n in nodes.values():
        if n.get("unnamed"):
            _tag(n, "unnamed", "zone", "started with docker run and no --name or tessera.name label")
            events.append({"ts": time.time(), "severity": "low", "source": "policy",
                           "title": f"Unnamed container {n['docker_name']} ({n.get('image') or 'image ?'})",
                           "detail": "Docker generated the name, so it cannot be told apart across restarts. "
                                     f"Add --label {NAME_LABEL}=<name> (or --name) where it is started.", "node": n["id"]})
    nets = {n["name"]: n for n in inv.networks}
    for n in nodes.values():
        if n["kind"] == "container":
            n["routing"] = routing.container_routes(n, nets)
    intel_hits = _intel(intel, nodes, edges, squid, signal, resolve, events) if intel else 0
    vuln_stats = _vulns(intel, vulns or {}, nodes, events)
    for f in (fw_config or {}).get("findings", []):
        if f["severity"] in ("critical", "high"):
            events.append({"ts": time.time(), "severity": f["severity"], "source": "paloalto",
                           "title": f"Firewall rule '{f['rule']}' {f['text']}",
                           "detail": f"from config export {fw_config.get('file', '')}", "node": None})
    workloads = _workloads(inv, nodes, edges, panos, fw_config, azure or [], reg, events, catalog or [], assess_fn)
    events.sort(key=lambda x: (-SEVERITY[x["severity"]], -x["ts"]))
    used = {n["parent"] for n in nodes.values()}
    zones = [{"id": n["name"], "internal": n["internal"], "subnets": n["subnets"], "kind": "docker"}
             for n in inv.networks if n["name"] in used]
    if HOST_ZONE in used:
        zones.append({"id": HOST_ZONE, "internal": False, "subnets": [], "kind": "host"})
    if LAN_ZONE in used:
        zones.append({"id": LAN_ZONE, "internal": False, "subnets": [], "kind": "lan"})
    if PERIMETER_ZONE in used:
        zones.append({"id": PERIMETER_ZONE, "internal": False, "subnets": [], "kind": "perimeter"})
    if EXTERNAL_ZONE in used:
        zones.append({"id": EXTERNAL_ZONE, "internal": False, "subnets": [], "kind": "external"})
    stats = {
        "containers": sum(1 for n in nodes.values() if n["kind"] == "container" and not n.get("ephemeral")),
        "ephemeral": sum(1 for n in nodes.values() if n.get("ephemeral")),
        "flows": sum(e["count"] for e in edges), "edges": len(edges),
        "violations": sum(1 for e in edges if e["verdict"] == "violation"),
        "perimeter_flows": sum(e["count"] for e in edges if e.get("kind") == "perimeter"),
        "egress_denied": sum(1 for s in squid if s["denied"]),
        "panos_records": len(panos), "panos_threats": sum(1 for p in signal if p["type"] == "THREAT"),
        "inbound_blocked": len(noise),
        "paths_down": sum(1 for t in (paths or {}).get("targets", []) if not t.get("up")),
        "events_high": sum(1 for ev in events if SEVERITY[ev["severity"]] >= 3),
        "intel_hits": intel_hits, **vuln_stats,
        "pending": sum(1 for w in workloads if w["status"] == "pending"),
    }
    return {"generated": time.time(), "hours": hours, "zones": zones, "nodes": list(nodes.values()),
            "edges": edges, "events": events, "stats": stats, "policy_mode": policy.get("mode", "observe"),
            "inventory": {"ok": inv.ok, "error": inv.error, "updated": inv.updated},
            "panos": _panos_summary(panos), "noise": _noise_summary(noise, intel), "paths": paths, "fw_routes": fw_routes or [], "fw_config": fw_config,
            "intel": intel.summary() if intel else None, "scanned_images": len(vulns or {}),
            "workloads": workloads, "baseline_needed": not reg.get("exists")}


BLOCKING = ("deny", "drop", "reset-both", "reset-client", "reset-server", "block", "block-ip", "block-url",
            "sinkhole", "drop-all-packets")
UNTRUST_HINTS = ("untrust", "outside", "internet", "wan", "external")


def _internal(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in INTERNAL if n.version == a.version)


def is_inbound_noise(p: dict) -> bool:
    """Internet -> firewall traffic that the firewall blocked. Scanners and bots: real, constant, and handled."""
    if (p.get("action") or "").lower() not in BLOCKING:
        return False
    from_untrust = any(h in (p.get("from_zone") or "").lower() for h in UNTRUST_HINTS)
    return from_untrust or (not _internal(p.get("src", "")) and p.get("src", "") != "")


def _noise_summary(noise: list[dict], intel) -> dict:
    """Aggregate blocked inbound records: what is knocking, where, how often."""
    if not noise:
        return {"records": 0}
    srcs, ports, apps, rules, hours = {}, {}, {}, {}, {}
    threats = 0
    for p in noise:
        s = srcs.setdefault(p["src"], {"n": 0, "ports": set(), "first": p["ts"], "last": p["ts"]})
        s["n"] += 1
        s["ports"].add(p["dport"])
        s["first"], s["last"] = min(s["first"], p["ts"]), max(s["last"], p["ts"])
        ports[p["dport"]] = ports.get(p["dport"], 0) + 1
        apps[p["app"] or "?"] = apps.get(p["app"] or "?", 0) + 1
        rules[p["rule"] or "?"] = rules.get(p["rule"] or "?", 0) + 1
        h = int(p["ts"] // 3600 * 3600)
        hours[h] = hours.get(h, 0) + 1
        threats += p["type"] == "THREAT"
    top = lambda d, k=10: [{"name": str(a), "count": b} for a, b in sorted(d.items(), key=lambda kv: -kv[1])[:k]]
    listed = 0
    sources = []
    for ip, s in sorted(srcs.items(), key=lambda kv: -kv[1]["n"]):
        lab = intel.ip(ip) if intel else ""
        listed += bool(lab)
        if len(sources) < 25:
            sources.append({"ip": ip, "count": s["n"], "ports": len(s["ports"]), "first": s["first"], "last": s["last"],
                            "listed": lab or "", "scanner": len(s["ports"]) >= 10})
    return {"records": len(noise), "threats": threats, "sources": len(srcs), "listed": listed,
            "scanners": sum(1 for s in srcs.values() if len(s["ports"]) >= 10),
            "top_sources": sources, "ports": top(ports), "apps": top(apps), "rules": top(rules, 6),
            "hourly": [{"ts": k, "count": v} for k, v in sorted(hours.items())]}


NAME_LABEL = "tessera.name"
_DOCKER_RANDOM = re.compile(r"^[a-z]+_[a-z]+$")


def is_docker_generated(name: str, labels: dict) -> bool:
    """`docker run` without --name gets adjective_scientist (gallant_dhawan). Compose always names its containers."""
    return bool(_DOCKER_RANDOM.match(name or "")) and "com.docker.compose.project" not in labels and NAME_LABEL not in labels


def display_name(name: str, image: str, labels: dict) -> str:
    if labels.get(NAME_LABEL):
        return labels[NAME_LABEL][:60]
    if is_docker_generated(name, labels) and image:
        short = image.split("@")[0].rsplit("/", 1)[-1].split(":")[0]
        return f"{short} · {name}"
    return name


STALE_AFTER = 2 * 3600


def _identify_stale(nodes: dict, edges: list) -> None:
    """Ephemeral nodes: when were they last active, and if unnamed, which named workload do they behave like?
    The guess compares who-it-talks-to (peer, port) with every named container: a hint, never a name."""
    talks: dict[str, set] = {}
    last: dict[str, float] = {}
    for e in edges:
        if e.get("kind") == "perimeter":
            continue
        talks.setdefault(e["src"], set()).add((e["dst"], e["dport"]))
        for nid in (e["src"], e["dst"]):
            last[nid] = max(last.get(nid, 0), e["last"])
    now = time.time()
    for nid, n in nodes.items():
        if not n.get("ephemeral"):
            continue
        n["last_active"] = last.get(nid, 0)
        n["stale"] = now - n["last_active"] > STALE_AFTER
        if not n["name"].startswith("unknown ") or nid not in talks:
            continue
        mine, best = talks[nid], None
        for oid, p in talks.items():
            o = nodes.get(oid)
            if oid == nid or not o or o.get("kind") != "container" or o["name"].startswith("unknown "):
                continue
            score = len(mine & p) / len(mine | p)
            if score >= 0.75 and (not best or score > best["score"]):
                best = {"like": o["name"], "score": round(score, 2)}
        if best:
            n["likely"] = best


HOST_ZONE, EXTERNAL_ZONE, LAN_ZONE, PERIMETER_ZONE = "host-network", "external", "home-lan", "perimeter"
FIREWALL = "firewall"
TOP_LAN_HOSTS = 30


def _perimeter(nodes: dict, edges: list, panos: list, fw_config: dict | None, host_lan_ip: str) -> None:
    """The Palo Alto as a node between the home LAN and the internet, built from its traffic logs.
    Container policy does not apply to these flows: they get verdict "perimeter"."""
    if not panos and not fw_config:
        return
    name = (fw_config or {}).get("hostname") or "Palo Alto firewall"
    nodes[FIREWALL] = {"id": FIREWALL, "name": name, "kind": "firewall", "zones": [], "image": "PAN-OS", "networks": {},
                       "labels": {}, "tags": [{"tag": "firewall", "source": "zone", "detail": "perimeter firewall"}],
                       "tag_names": ["firewall"], "role": "firewall", "parent": PERIMETER_ZONE,
                       "fw": {"zones": [z["name"] for z in (fw_config or {}).get("zones", [])],
                              "rules": len((fw_config or {}).get("rules", [])),
                              "findings": len((fw_config or {}).get("findings", [])), "records": len(panos)}}
    if not panos:
        return
    per_host: dict[str, dict] = {}
    out_bytes, out_n, out_fail, apps_out = 0, 0, 0, {}
    for p in panos:
        if p["type"] != "TRAFFIC":
            continue
        try:
            a = ipaddress.ip_address(p["src"])
        except ValueError:
            continue
        if not any(a in n for n in INTERNAL if n.version == a.version):
            continue  # inbound from outside: shown as events, not as LAN hosts
        h = per_host.setdefault(p["src"], {"n": 0, "bytes": 0, "fail": 0, "apps": {}, "ports": {}, "first": p["ts"], "last": p["ts"],
                                           "zone": p["from_zone"]})
        denied = p["action"] in ("deny", "drop", "reset-both", "reset-client", "reset-server")
        h["n"] += 1
        h["bytes"] += p["bytes"]
        h["fail"] += int(denied)
        h["apps"][p["app"] or "?"] = h["apps"].get(p["app"] or "?", 0) + 1
        h["ports"][p["dport"]] = h["ports"].get(p["dport"], 0) + 1
        h["first"], h["last"] = min(h["first"], p["ts"]), max(h["last"], p["ts"])
        if not any(x in (p["to_zone"] or "").lower() for x in ("trust",)) or "untrust" in (p["to_zone"] or "").lower():
            out_n += 1
            out_bytes += p["bytes"]
            out_fail += int(denied)
            apps_out[p["app"] or "?"] = apps_out.get(p["app"] or "?", 0) + 1
    ranked = sorted(per_host.items(), key=lambda kv: -kv[1]["n"])
    keep, rest = ranked[:TOP_LAN_HOSTS], ranked[TOP_LAN_HOSTS:]
    if rest:
        agg = {"n": 0, "bytes": 0, "fail": 0, "apps": {}, "ports": {}, "first": min(r[1]["first"] for r in rest),
               "last": max(r[1]["last"] for r in rest), "zone": rest[0][1]["zone"]}
        for _, r in rest:
            agg["n"] += r["n"]; agg["bytes"] += r["bytes"]; agg["fail"] += r["fail"]
            for k, v in r["apps"].items():
                agg["apps"][k] = agg["apps"].get(k, 0) + v
        keep.append((f"{len(rest)} more hosts", agg))
    top = lambda d: [k for k, _ in sorted(d.items(), key=lambda kv: -kv[1])[:4]]
    for ip, h in keep:
        nid = HOST if host_lan_ip and ip == host_lan_ip else f"lan {ip}"
        if nid not in nodes:
            nodes[nid] = {"id": nid, "name": f"Docker host ({ip})" if nid == HOST else ip, "kind": "lan", "zones": [],
                          "image": "", "networks": {}, "labels": {},
                          "tags": [{"tag": "lan", "source": "zone", "detail": f"firewall zone {h['zone']}"}],
                          "tag_names": ["lan"], "role": "lan", "parent": LAN_ZONE}
        dport = max(h["ports"], key=h["ports"].get) if h["ports"] else 0
        edges.append({"id": f"{nid}>{FIREWALL}", "src": nid, "dst": FIREWALL, "dport": dport, "proto": "any", "count": h["n"],
                      "failed": h["fail"], "bytes": h["bytes"], "services": top(h["apps"]), "first": h["first"], "last": h["last"],
                      "sensors": ["paloalto"], "peers": [], "verdict": "perimeter", "rule": "", "kind": "perimeter"})
    if out_n:
        nodes.setdefault(INTERNET, {"id": INTERNET, "name": "Internet", "kind": "special", "zones": [], "image": "",
                                    "networks": {}, "labels": {}, "tags": [{"tag": INTERNET, "source": "zone", "detail": "special node"}],
                                    "tag_names": [INTERNET], "role": INTERNET, "parent": EXTERNAL_ZONE})
        edges.append({"id": f"{FIREWALL}>{INTERNET}", "src": FIREWALL, "dst": INTERNET, "dport": 443, "proto": "any",
                      "count": out_n, "failed": out_fail, "bytes": out_bytes, "services": top(apps_out),
                      "first": min(p["ts"] for p in panos), "last": max(p["ts"] for p in panos), "sensors": ["paloalto"],
                      "peers": [], "verdict": "perimeter", "rule": "", "kind": "perimeter"})


def _parent_zone(n: dict, inv) -> str | None:
    zones = n.get("zones") or []
    if n["kind"] == "lan":
        return LAN_ZONE
    if n["id"] == INTERNET:
        return EXTERNAL_ZONE
    if not zones:
        return HOST_ZONE   # host networking (Zeek sensors), the Docker host itself

    by_name = {x["name"]: x for x in inv.networks}
    external = [z for z in zones if z in by_name and not by_name[z]["internal"]]
    # a gateway sits in the zone it opens to (edge-proxy -> ai-edge, egress-proxy -> ai-egress)
    return (external or zones)[0] if len(zones) > 1 else zones[0]


def _events(edges, nodes, squid, panos, resolve) -> list[dict]:
    ev: list[dict] = []

    def add(ts, severity, source, title, detail, node=None):
        ev.append({"ts": ts, "severity": severity, "source": source, "title": title, "detail": detail,
                   "node": node})

    for e in edges:
        if e.get("kind") == "perimeter":
            continue          # firewall traffic: judged by the firewall's own events, not container policy
        src, dst = nodes[e["src"]], nodes[e["dst"]]
        if e["dst"] == INTERNET and "egress-gateway" not in src["tag_names"]:
            add(e["last"], "critical", "policy", f"{src['name']} reached the internet directly",
                f"{e['count']} connection(s) to port {e['dport']} bypassing the egress proxy", src["id"])
        elif e["verdict"] == "violation":
            add(e["last"], "high", "policy", f"Flow not in policy: {src['name']} -> {dst['name']}:{e['dport']}",
                f"{e['count']} connection(s), {e['bytes']} bytes", src["id"])
        if e["failed"] >= 3 and e["failed"] == e["count"]:
            add(e["last"], "medium", "zeek", f"Repeated failed connections {src['name']} -> {dst['name']}:{e['dport']}",
                f"{e['failed']} attempts, none completed", src["id"])
    denied: dict[tuple, dict] = {}
    denies: dict[tuple, dict] = {}
    for s in squid:
        if s["denied"]:
            k = (s["client"], s["host"])
            d = denied.setdefault(k, {"ts": s["ts"], "n": 0})
            d["n"] += 1
            d["ts"] = max(d["ts"], s["ts"])
    for (client, host), d in denied.items():
        nid = resolve(client)
        add(d["ts"], "medium", "squid", f"Egress denied: {nodes[nid]['name']} -> {host}",
            f"{d['n']} request(s) blocked by the allowlist", nid)
    for p in panos:
        if p["type"] == "THREAT":
            sev = p["severity"] if p["severity"] in SEVERITY else "high"
            add(p["ts"], sev, "paloalto", f"Threat: {p['threat'] or p['app']}",
                f"{p['src']} -> {p['dst']}:{p['dport']} ({p['from_zone']} -> {p['to_zone']}), action {p['action']}")
        elif p["action"] in ("deny", "drop", "reset-both", "reset-client", "reset-server"):
            k = (p["src"], p["dst"], p["dport"], p["action"], p["rule"])
            d = denies.setdefault(k, {"n": 0, "ts": p["ts"], "p": p})
            d["n"] += 1
            d["ts"] = max(d["ts"], p["ts"])
    inbound: dict[tuple, dict] = {}
    for p in panos:                       # internet-initiated sessions the firewall let through
        if p["type"] != "TRAFFIC" or (p["action"] or "").lower() in BLOCKING:
            continue
        from_untrust = any(h in (p["from_zone"] or "").lower() for h in UNTRUST_HINTS)
        if from_untrust or (p["src"] and not _internal(p["src"]) and _internal(p["dst"])):
            d = inbound.setdefault((p["src"], p["dst"], p["dport"]), {"n": 0, "ts": p["ts"], "bytes": 0, "p": p})
            d["n"] += 1
            d["bytes"] += p["bytes"]
            d["ts"] = max(d["ts"], p["ts"])
    for (src, dst, dport), d in inbound.items():
        p = d["p"]
        add(d["ts"], "high", "paloalto", f"Inbound from internet ALLOWED: {src} -> {dst}:{dport}" + (f" ({d['n']}x)" if d["n"] > 1 else ""),
            f"app {p['app'] or '?'}, rule {p['rule'] or '?'}, {p['from_zone']} -> {p['to_zone']}, {d['bytes']} bytes. "
            "Internet-initiated sessions are unusual on a corporate-style network: confirm this is a published service.")
    for (src, dst, dport, action, rule), d in denies.items():   # one event per flow, not per record
        p = d["p"]
        add(d["ts"], "low", "paloalto", f"Firewall {action}: {src} -> {dst}:{dport}" + (f" ({d['n']}x)" if d["n"] > 1 else ""),
            f"app {p['app'] or '?'}, rule {rule or '?'}, {p['from_zone']} -> {p['to_zone']}")
    ev.sort(key=lambda x: (-SEVERITY[x["severity"]], -x["ts"]))
    return ev[:500]


def _tag(n: dict, tag: str, source: str, detail: str) -> None:
    if tag not in n["tag_names"]:
        n["tags"].append({"tag": tag, "source": source, "detail": detail})
        n["tag_names"].append(tag)


def _intel(intel, nodes, edges, squid, panos, resolve, events) -> int:
    """Known-malicious domains (Squid), IPs (Zeek, outside), and firewall peers (Palo Alto)."""
    hits = 0
    seen = set()
    for s in squid:
        src = intel.domain(s["host"])
        if not src or (s["client"], s["host"]) in seen:
            continue
        seen.add((s["client"], s["host"]))
        nid = resolve(s["client"])
        hits += 1
        _tag(nodes[nid], "malicious-contact", "intel", f"{s['host']} ({src})")
        events.append({"ts": s["ts"], "severity": "critical", "source": "intel",
                       "title": f"Known-malicious domain: {nodes[nid]['name']} -> {s['host']}",
                       "detail": f"listed by {src}; {'blocked by the egress allowlist' if s['denied'] else 'ALLOWED through the proxy'}",
                       "node": nid})
    for e in edges:
        for ip in e.get("peers", []):
            src = intel.ip(ip)
            if src:
                hits += 1
                n = nodes[e["src"]]
                _tag(n, "malicious-contact", "intel", f"{ip} ({src})")
                via = " via the egress proxy: check Squid for the requesting container" if "egress-gateway" in n["tag_names"] else ""
                events.append({"ts": e["last"], "severity": "critical", "source": "intel",
                               "title": f"Connection to known-malicious IP {ip}", "detail": f"from {n['name']}{via}; listed by {src}",
                               "node": n["id"]})
    per_ip: dict[str, dict] = {}        # each address once (exports have 100k+ records)
    for p in panos:
        allowed = p["action"] not in ("deny", "drop", "sinkhole", "reset-both", "reset-client", "reset-server")
        for ip in (p["src"], p["dst"]):
            x = per_ip.get(ip)
            if x is None:
                per_ip[ip] = {"p": p, "allowed": allowed, "n": 1}
            else:
                x["n"] += 1
                if allowed and not x["allowed"]:
                    x["allowed"], x["p"] = True, p      # report the allowed record: it is the dangerous one
    for ip, x in per_ip.items():
        src = intel.ip(ip)
        if not src:
            continue
        p = x["p"]
        hits += 1
        events.append({"ts": p["ts"], "severity": "critical" if x["allowed"] else "high", "source": "intel",
                       "title": f"Firewall saw known-malicious {ip}" + (" (ALLOWED)" if x["allowed"] else " (blocked)"),
                       "detail": f"{p['src']} -> {p['dst']}:{p['dport']} {p['app']} action {p['action']}; "
                                 f"{x['n']} record(s); listed by {src}", "node": None})
    return hits


def exposure(n: dict) -> list[str]:
    t = set(n.get("tag_names", []))
    out = []
    if "ui-exposed" in t or "ingress-gateway" in t:
        out.append("reachable from the edge")
    if t & {"internet-consumer", "direct-internet", "egress-gateway"}:
        out.append("talks to the internet")
    if "direct-internet" in t:
        out.append("bypasses the egress proxy")
    if "unmonitored" in t:
        out.append("unmonitored")
    if "malicious-contact" in t:
        out.append("contacted a malicious host")
    return out


def _vulns(intel, reports: dict, nodes: dict, events: list) -> dict:
    """CVEs belong to images; traffic tells which vulnerable container is actually exposed."""
    kev = intel.kev if intel else {}
    crit_exposed = kev_total = 0
    for n in nodes.values():
        if n["kind"] != "container":
            continue
        rep = trivy.for_image(reports, n.get("image", ""))
        if not rep:
            continue
        exp = exposure(n)
        kev_hits = [v for v in rep["vulns"] if v["id"] in kev]
        for v in kev_hits:
            v["kev"] = kev[v["id"]]
        c = rep["counts"]
        risk = (c["CRITICAL"] * 10 + c["HIGH"] * 3 + len(kev_hits) * 25) * (1 + len(exp))
        n["vulns"] = {"counts": c, "fixable": rep["fixable"], "top": rep["vulns"][:25], "kev": kev_hits[:20],
                      "exposure": exp, "risk": risk, "scanned": rep["scanned"]}
        kev_total += len(kev_hits)
        if kev_hits and exp:
            events.append({"ts": time.time(), "severity": "critical", "source": "vuln",
                           "title": f"Exploited-in-the-wild CVE on an exposed container: {n['name']}",
                           "detail": f"{', '.join(v['id'] for v in kev_hits[:4])} (CISA KEV); exposure: {', '.join(exp)}",
                           "node": n["id"]})
        elif c["CRITICAL"] and exp:
            crit_exposed += 1
            events.append({"ts": time.time(), "severity": "high", "source": "vuln",
                           "title": f"{c['CRITICAL']} critical CVE(s) on an exposed container: {n['name']}",
                           "detail": f"exposure: {', '.join(exp)}; {rep['fixable']} fixable by updating the image",
                           "node": n["id"]})
    return {"vuln_critical_exposed": crit_exposed, "kev_hits": kev_total}


def _workloads(inv, nodes, edges, panos, fw_config, azure, reg, events, catalog, assess_fn) -> list[dict]:
    """Every workload, whatever its kind, with its onboarding status."""
    hist = inv.history.seen if getattr(inv, "history", None) else {}
    out: dict[str, dict] = {}
    for n in nodes.values():
        if n["kind"] != "container" or n["name"].startswith("unknown "):
            continue
        k = n["workload_key"]
        w = out.get(k)
        if w:  # several runs of the same image: one workload
            w["instances"].append(n["name"])
            continue
        h = hist.get(k, {})
        out[k] = {"key": k, "kind": "container", "name": n["name"], "detail": n.get("image", ""),
                  "where": ", ".join(n.get("zones", [])) or "host network", "node": n["id"], "instances": [n["name"]],
                  "first_seen": h.get("first_seen"), "last_seen": h.get("last_seen"), "status": n["onboarding"],
                  "running": n.get("state") == "running"}
        if n["onboarding"] == "pending" and assess_fn:
            out[k]["rules"] = ob.proposed_rules(n, edges, nodes, catalog, assess_fn)
    # on-prem hosts: private addresses the firewall saw, named from its address objects
    names = {}
    for a in (fw_config or {}).get("address_objects", []):
        v = a["value"][:-3] if a["value"].endswith("/32") else a["value"]
        try:
            ipaddress.ip_address(v)
            names[v] = a["name"]
        except ValueError:
            pass
    seen_lan: dict[str, dict] = {}
    for p in panos:
        for ip, zone in ((p["src"], p["from_zone"]), (p["dst"], p["to_zone"])):
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                continue
            untrusted = any(h in (zone or "").lower() for h in ("untrust", "outside", "internet", "wan", "external"))
            if not untrusted and any(a in n for n in INTERNAL if n.version == a.version) and not inv.network_of(ip):
                s = seen_lan.setdefault(ip, {"zone": zone, "first": p["ts"], "last": p["ts"], "apps": set(), "n": 0})
                s["first"], s["last"] = min(s["first"], p["ts"]), max(s["last"], p["ts"])
                s["apps"].add(p["app"] or "?")
                s["n"] += 1
    for n in nodes.values():
        if n["kind"] == "lan":
            seen_lan.setdefault(n["name"], {"zone": "seen by Zeek", "first": None, "last": None, "apps": set(), "n": 0})
    for ip, s in seen_lan.items():
        k = f"host:{ip}"
        st, entry = ob.status(reg, k)
        out[k] = {"key": k, "kind": "onprem", "name": (entry or {}).get("name") or names.get(ip, ip), "detail": ip,
                  "where": f"firewall zone {s['zone']}", "first_seen": s["first"], "last_seen": s["last"], "status": st,
                  "running": True, "apps": sorted(s["apps"])[:12], "records": s["n"]}
    for v in azure:
        k = "azure:" + v["id"].lower()
        st, _ = ob.status(reg, k)
        out[k] = {"key": k, "kind": "azure", "name": v["name"], "detail": " ".join(x for x in (v["type"], v.get("size", ""), v.get("os", "")) if x),
                  "where": f"{v.get('location', '')} / {v.get('group', '')}", "first_seen": None, "last_seen": None,
                  "status": st, "running": "running" in str(v.get("state", "")).lower() or v["type"] != "VM",
                  "ips": v.get("private_ips", []) + v.get("public_ips", []), "public": bool(v.get("public_ips")),
                  "azure_tags": v.get("tags", {}), "state": v.get("state", "")}
    result = sorted(out.values(), key=lambda w: ({"pending": 0, "rejected": 1, "approved": 2}[w["status"]], w["kind"], w["name"]))
    if reg.get("exists"):
        for w in result:
            if w["status"] == "pending":
                events.append({"ts": w["first_seen"] or time.time(), "severity": "medium", "source": "onboarding",
                               "title": f"New {w['kind']} workload awaiting review: {w['name']}",
                               "detail": f"{w['detail']} in {w['where']}", "node": w.get("node")})
            elif w["status"] == "rejected" and w["running"]:
                events.append({"ts": time.time(), "severity": "high", "source": "onboarding",
                               "title": f"Rejected workload is still running: {w['name']}",
                               "detail": f"{w['detail']} in {w['where']}", "node": w.get("node")})
    return result


def _unmonitored(inv, nodes: dict, zeek: list[dict]) -> list[dict]:
    """A container whose every network has a route out (not internal) and on which no sensor has seen
    a single flow is outside the segmentation: it can reach the internet and nobody would know."""
    seen_nets = set()
    for f in zeek:
        for ip in (f["src"], f["dst"]):
            n = inv.network_of(ip)
            if n:
                seen_nets.add(n["name"])
    by_name = {n["name"]: n for n in inv.networks}
    out = []
    for n in nodes.values():
        if n["kind"] != "container" or n.get("ephemeral") or n.get("state") != "running":
            continue
        zones = [z for z in n.get("zones", []) if z in by_name]
        if not zones or "control" in n["tag_names"]:
            continue
        if all(not by_name[z]["internal"] and z not in seen_nets for z in zones):
            out.append({"ts": time.time(), "severity": "high", "source": "policy",
                        "title": f"Unmonitored container with a route out: {n['name']}",
                        "detail": f"on {', '.join(zones)}: not internal, no sensor traffic seen. Its traffic "
                                  "bypasses the egress proxy and Zeek. Move it to an internal zone or add a sensor.",
                        "node": n["id"]})
            n["tags"].append({"tag": "unmonitored", "source": "zone", "detail": "no sensor on its networks"})
            n["tag_names"].append("unmonitored")
    return out


def _panos_summary(panos: list[dict]) -> dict:
    apps, zones, actions = defaultdict(int), defaultdict(int), defaultdict(int)
    for p in panos:
        apps[p["app"] or "?"] += 1
        zones[f"{p['from_zone']} -> {p['to_zone']}"] += 1
        actions[p["action"] or "?"] += 1
    top = lambda d: sorted(({"name": k, "count": v} for k, v in d.items()), key=lambda x: -x["count"])[:10]
    return {"records": len(panos), "apps": top(apps), "zone_pairs": top(zones), "actions": top(actions)}
