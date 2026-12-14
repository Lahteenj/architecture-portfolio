"""Workload onboarding: nothing joins the platform without a human looking at it once.

Identity of a workload (stable across restarts and IP changes):
  compose:<project>/<service>   containers started by Docker Compose
  image:<repository>            one-off runs with Docker's random names (e.g. every jari-mcp agent run):
                                approved once per image, not once per run
  name:<container>              everything else

State:
  /data/workloads.json     first/last seen of every workload ever observed (machine-written)
  /config/workloads.yaml   the approved / rejected registry (written by the UI, human decisions)

Tessera still never blocks: "reject" raises an event and shows the command to disconnect the container.
"""
import re
import time
from pathlib import Path

import yaml

RANDOM_NAME = re.compile(r"^[a-z]+_[a-z]+$")   # Docker's generated names: adjective_surname
KEY_RE = re.compile(r"^(compose|image|name|host|azure):[A-Za-z0-9_.:/@-]{1,300}$")
TAG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
HEADER = ("# Tessera approved-workload registry. Written by the Onboarding tab; each entry is a human decision.\n"
          "# key: compose:<project>/<service> | image:<repository> | name:<container>\n")


def workload_key(c: dict) -> str:
    labels = c.get("labels") or {}
    project, service = labels.get("com.docker.compose.project"), labels.get("com.docker.compose.service")
    if project and service:
        return f"compose:{project}/{service}"
    image = str(c.get("image", ""))
    if RANDOM_NAME.match(c.get("name", "")) and image and not image.startswith("sha256:"):
        return "image:" + image.rsplit(":", 1)[0] if ":" in image.rsplit("/", 1)[-1] else "image:" + image
    return f"name:{c.get('name', '')}"


def load_registry(text: str | None) -> dict:
    data = yaml.safe_load(text or "") or {}
    data.setdefault("approved", [])
    data.setdefault("rejected", [])
    data["exists"] = text is not None
    for e in data["approved"] + data["rejected"]:
        if not KEY_RE.match(str(e.get("key", ""))):
            raise ValueError(f"invalid workload key: {e.get('key')}")
    return data


def dump_registry(reg: dict) -> str:
    body = {"approved": reg["approved"], "rejected": reg["rejected"]}
    return HEADER + yaml.safe_dump(body, sort_keys=False, allow_unicode=True, width=160)


def status(reg: dict, key: str) -> tuple[str, dict | None]:
    for e in reg["approved"]:
        if e["key"] == key:
            return "approved", e
    for e in reg["rejected"]:
        if e["key"] == key:
            return "rejected", e
    return "pending", None


def validate_approval(body: dict) -> dict:
    key = str(body.get("key", ""))
    if not KEY_RE.match(key):
        raise ValueError("invalid workload key")
    role = str(body.get("role", "")).strip()
    if not TAG_RE.match(role) or role.startswith("unknown"):
        raise ValueError("role: one word of letters, digits, - _ .")
    tags = [str(t).strip() for t in body.get("tags") or [] if str(t).strip()]
    if not all(TAG_RE.match(t) for t in tags):
        raise ValueError("tags: letters, digits, - _ . only")
    clean = lambda s, n: re.sub(r"[\r\n]", " ", str(s or "")).strip()[:n]
    return {"key": key, "name": clean(body.get("name"), 80), "owner": clean(body.get("owner"), 60) or "unassigned",
            "role": role, "tags": list(dict.fromkeys([role] + tags)), "purpose": clean(body.get("purpose"), 200),
            "approved": time.strftime("%Y-%m-%d")}


def upsert(reg: dict, entry: dict, as_status: str) -> dict:
    reg["approved"] = [e for e in reg["approved"] if e["key"] != entry["key"]]
    reg["rejected"] = [e for e in reg["rejected"] if e["key"] != entry["key"]]
    reg[as_status].append(entry)
    reg["approved"].sort(key=lambda e: e["key"])
    return reg


def proposed_rules(node: dict, edges: list[dict], nodes: dict, catalog: list[dict], assess_fn) -> list[dict]:
    """One role-based rule per observed flow type of this workload. '@self' is replaced by the role the
    reviewer chooses. Flows to or from unidentified containers are listed but cannot become rules."""
    out, seen = [], set()
    for e in edges:
        if node["id"] not in (e["src"], e["dst"]) or e.get("kind") == "perimeter":
            continue
        other = nodes[e["dst"] if e["src"] == node["id"] else e["src"]]
        outbound = e["src"] == node["id"]
        a = assess_fn(e, nodes, edges, catalog)
        other_sel = None if other["name"].startswith("unknown ") else (other["role"] if other["kind"] == "container" else other["id"])
        rule = None
        if other_sel:
            rule = {"from": "@self" if outbound else other_sel, "to": other_sel if outbound else "@self", "ports": [e["dport"]]}
            sig = (rule["from"], rule["to"], e["dport"])
            if sig in seen:
                continue
            seen.add(sig)
        out.append({"edge": e["id"], "direction": "out" if outbound else "in", "peer": other["name"], "port": e["dport"],
                    "count": e["count"], "verdict_policy": e["verdict"], "verdict_catalog": a["verdict"],
                    "why": a["matches"][0]["why"] if a["matches"] else "", "rule": rule,
                    "default_on": bool(rule) and e["verdict"] != "allowed" and a["verdict"] in ("expected", "conditional")})
    return out


class WorkloadHistory:
    """first/last seen per workload key, persisted in /data."""

    def __init__(self, data_dir: Path):
        self.file = data_dir / "workloads.json"
        try:
            import json
            self.seen: dict = json.loads(self.file.read_text())
        except (OSError, ValueError):
            self.seen = {}

    def observe(self, containers: list[dict]) -> None:
        import json
        now = time.time()
        for c in containers:
            k = workload_key(c)
            w = self.seen.setdefault(k, {"first_seen": now, "name": c["name"], "image": c.get("image", "")})
            w.update(last_seen=now, name=c["name"], image=c.get("image", ""),
                     networks=sorted((c.get("networks") or {}).keys()))
        try:
            self.file.parent.mkdir(parents=True, exist_ok=True)
            self.file.write_text(json.dumps(self.seen))
        except OSError:
            pass
