"""Tessera web app: JSON API + the single-page UI.

Browser-facing hardening (the UI runs on localhost, which a malicious web page can try to reach):
- Host header must be one of TESSERA_ALLOWED_HOSTS  -> blocks DNS-rebinding attacks
- Every state-changing request needs the header X-Tessera-Request: 1 and, if present, a matching
  Origin  -> a cross-site form or fetch cannot set it without a CORS preflight, which is never allowed
- Strict Content-Security-Policy, no inline script, no framing
- Writes are limited to the tag rules and policy files, validated before saving
"""
import asyncio
import json
import logging
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles

from tessera import __version__, advisor, model, onboarding, routes
from tessera.intel import Intel
from tessera.sources.paths import read_history, read_paths
from tessera.sources import targets as probe_targets
from tessera.config import (ALLOWED_HOSTS, CONFIG_DIR, HOST_LAN_IP, INTEL_DIR, INVENTORY_DIR, LOGS_DIR, OLLAMA_MODEL, OLLAMA_URL, PANOS_DIR,
                            POLL_SECONDS, SCANS_DIR, TARGETS_DIR, TRACES_DIR,
                            WINDOW_HOURS)
from tessera.inventory import Inventory

log = logging.getLogger("tessera")
from tessera.sources import azure, panos, panos_config, squid, trivy, zeek

STATIC = Path(__file__).with_name("static")
DEFAULTS = Path(__file__).with_name("defaults")
FILES = {"rules": "tags.yaml", "policy": "policy.yaml", "catalog": "catalog.yaml"}
VALIDATE = {"rules": model.load_rules, "policy": model.load_policy, "catalog": advisor.load_catalog}
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")

inv = Inventory()


@asynccontextmanager
async def lifespan(_app):
    async def poll():
        while True:
            await inv.refresh()
            await asyncio.sleep(POLL_SECONDS)
    tasks = [asyncio.create_task(poll()), asyncio.create_task(inv.watch_events())]
    yield
    for t in tasks:
        t.cancel()


app = FastAPI(title="Tessera", version=__version__, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
_cache: dict[int, tuple[float, dict]] = {}


def config_text(kind: str) -> str:
    f = CONFIG_DIR / FILES[kind]
    if f.exists():
        return f.read_text(encoding="utf-8")
    return (DEFAULTS / FILES[kind]).read_text(encoding="utf-8")


def registry() -> dict:
    f = CONFIG_DIR / "workloads.yaml"
    return onboarding.load_registry(f.read_text(encoding="utf-8") if f.exists() else None)


def save_registry(reg: dict) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    tmp = CONFIG_DIR / "workloads.yaml.tmp"
    tmp.write_text(onboarding.dump_registry(reg), encoding="utf-8")
    tmp.replace(CONFIG_DIR / "workloads.yaml")
    _cache.clear()


def snapshot(hours: int) -> dict:
    hit = _cache.get(hours)
    if hit and time.time() - hit[0] < 15:
        return hit[1]
    rules = model.load_rules(config_text("rules"))
    policy = model.load_policy(config_text("policy"))
    snap = model.build(inv, zeek.read_conns(LOGS_DIR, hours), squid.read_requests(LOGS_DIR, hours),
                       panos.read_logs(PANOS_DIR, hours), rules, policy, hours,
                       intel=Intel.load(INTEL_DIR / "intel.json"), vulns=trivy.read_reports(SCANS_DIR),
                       paths=read_paths(TRACES_DIR), fw_routes=routes.read_panos_routes(PANOS_DIR), fw_config=panos_config.read_configs(PANOS_DIR),
                       registry=registry(), azure=azure.read_inventory(INVENTORY_DIR),
                       catalog=advisor.load_catalog(config_text("catalog")), assess_fn=advisor.assess,
                       host_lan_ip=HOST_LAN_IP)
    _cache[hours] = (time.time(), snap)
    return snap


@app.middleware("http")
async def guard(request: Request, call_next):
    host = (request.headers.get("host") or "").lower()
    if ALLOWED_HOSTS and host not in ALLOWED_HOSTS:
        return PlainTextResponse("Host not allowed", status_code=421)
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        if request.headers.get("x-tessera-request") != "1":
            return PlainTextResponse("Missing X-Tessera-Request header", status_code=403)
        if origin and origin.split("://", 1)[-1].lower() not in ALLOWED_HOSTS:
            return PlainTextResponse("Cross-origin request refused", status_code=403)
    if request.method == "OPTIONS":
        return Response(status_code=403)  # no CORS, ever
    resp = await call_next(request)
    resp.headers["Content-Security-Policy"] = CSP
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/api/health")
def health() -> dict:
    return {"version": __version__, "docker_api": inv.ok, "error": inv.error,
            "zeek": (LOGS_DIR / "zeek").is_dir(), "squid": (LOGS_DIR / "squid" / "access.log").exists(),
            "paloalto": PANOS_DIR.is_dir(), "intel": (INTEL_DIR / "intel.json").exists(),
            "scans": SCANS_DIR.is_dir() and any(SCANS_DIR.glob("*.json")),
            "paths": (TRACES_DIR / "latest.json").exists()}


@app.get("/api/snapshot")
def get_snapshot(hours: int = WINDOW_HOURS) -> JSONResponse:
    hours = max(1, min(hours, 168))
    try:
        return JSONResponse(snapshot(hours))
    except ValueError as e:  # broken rules/policy file: say so instead of a blank map
        raise HTTPException(422, f"Configuration error: {e}")


@app.get("/api/paths/history")
def paths_history(name: str, hours: float = 24) -> JSONResponse:
    """Every full trace and per-hop stats for one probe target: the timeline hover replays them."""
    return JSONResponse(read_history(TRACES_DIR, name[:40], hours))


@app.get("/api/paths/targets")
def get_targets() -> JSONResponse:
    return JSONResponse({"targets": probe_targets.load(TARGETS_DIR), "max": probe_targets.MAX_TARGETS})


@app.put("/api/paths/targets")
async def put_targets(request: Request) -> dict:
    """Replace the probe's target list. Guarded like every change (header + origin); validated strictly."""
    body = await request.body()
    if len(body) > 20_000:
        raise HTTPException(413, "Too large")
    try:
        targets = probe_targets.validate(json.loads(body.decode("utf-8")))
    except (ValueError, UnicodeDecodeError) as e:
        raise HTTPException(422, f"Not saved: {e}")
    try:
        probe_targets.save(TARGETS_DIR, targets)
    except OSError as e:
        raise HTTPException(503, f"Not saved: targets folder not writable ({type(e).__name__})")
    log.info("probe targets changed: %s", ", ".join(t["name"] for t in targets))
    return {"saved": len(targets)}


@app.get("/api/config/{kind}")
def get_config(kind: str) -> PlainTextResponse:
    if kind not in FILES:
        raise HTTPException(404)
    return PlainTextResponse(config_text(kind))


@app.put("/api/config/{kind}")
async def put_config(kind: str, request: Request) -> dict:
    if kind not in FILES:
        raise HTTPException(404)
    body = await request.body()
    if len(body) > 200_000:
        raise HTTPException(413, "Too large")
    text = body.decode("utf-8", errors="strict")
    try:
        VALIDATE[kind](text)
    except Exception as e:  # noqa: BLE001 - any parse error is a user error here
        raise HTTPException(422, f"Not saved: {e}")
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    tmp = CONFIG_DIR / (FILES[kind] + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(CONFIG_DIR / FILES[kind])
    _cache.clear()
    return {"saved": FILES[kind]}


@app.post("/api/policy/propose")
def propose(hours: int = WINDOW_HOURS) -> PlainTextResponse:
    snap = snapshot(max(1, min(hours, 168)))
    nodes = {n["id"]: n for n in snap["nodes"]}
    return PlainTextResponse(model.propose_policy(snap["edges"], nodes))


def _edge(hours: int, edge_id: str):
    snap = snapshot(max(1, min(hours, 168)))
    nodes = {n["id"]: n for n in snap["nodes"]}
    edge = next((e for e in snap["edges"] if e["id"] == edge_id), None)
    if not edge:
        raise HTTPException(404, "Flow not found in this time window")
    return snap, nodes, edge


@app.get("/api/advice")
def advice(edge: str, hours: int = WINDOW_HOURS) -> dict:
    snap, nodes, e = _edge(hours, edge)
    out = advisor.assess(e, nodes, snap["edges"], advisor.load_catalog(config_text("catalog")))
    out["ai_available"] = bool(OLLAMA_URL)
    return out


@app.post("/api/advice/explain")
async def explain(edge: str, hours: int = WINDOW_HOURS) -> dict:
    if not OLLAMA_URL:
        raise HTTPException(503, "Local AI is disabled (TESSERA_OLLAMA_URL is empty)")
    snap, nodes, e = _edge(hours, edge)
    a = advisor.assess(e, nodes, snap["edges"], advisor.load_catalog(config_text("catalog")))
    s, d = nodes[e["src"]], nodes[e["dst"]]
    facts = {"src": s["name"], "dst": d["name"], "dport": e["dport"], "proto": e["proto"], "count": e["count"],
             "bytes": e["bytes"], "failed": e["failed"], "matches": a["matches"], "fingerprint": a["fingerprint"],
             "src_tags": [t for t in s["tag_names"] if not t.startswith("zone:")],
             "dst_tags": [t for t in d["tag_names"] if not t.startswith("zone:")]}
    try:
        text = await advisor.explain(facts, OLLAMA_URL, OLLAMA_MODEL)
    except Exception as ex:  # noqa: BLE001
        raise HTTPException(502, f"Local model not reachable: {type(ex).__name__}")
    return {"model": OLLAMA_MODEL, "text": text}


@app.post("/api/policy/allow")
async def allow(request: Request) -> dict:
    try:
        rule = advisor.validate_rule(await request.json())
        text = advisor.append_rule(config_text("policy"), rule)
        model.load_policy(text)
    except ValueError as e:
        raise HTTPException(422, f"Not added: {e}")
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    tmp = CONFIG_DIR / "policy.yaml.tmp"
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(CONFIG_DIR / "policy.yaml")
    _cache.clear()
    return {"added": rule}


@app.post("/api/onboarding/approve")
async def approve(request: Request) -> dict:
    """Approve a workload; optionally add role-based rules for its observed flows ('@self' = its role)."""
    body = await request.json()
    try:
        entry = onboarding.validate_approval(body)
        rules = []
        for r in body.get("rules") or []:
            r = {**r, "from": entry["role"] if r.get("from") == "@self" else r.get("from"),
                 "to": entry["role"] if r.get("to") == "@self" else r.get("to")}
            r.setdefault("name", f"{r['from']}-to-{r['to']}".replace(":", "-"))
            r["reason"] = f"onboarding of {entry['name'] or entry['key']}"
            rules.append(advisor.validate_rule(r))
        text = config_text("policy")
        for r in rules:
            text = advisor.append_rule(text, r)
        model.load_policy(text)
    except (ValueError, KeyError) as e:
        raise HTTPException(422, f"Not approved: {e}")
    reg = onboarding.upsert(registry(), entry, "approved")
    if rules:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        tmp = CONFIG_DIR / "policy.yaml.tmp"
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(CONFIG_DIR / "policy.yaml")
    save_registry(reg)
    return {"approved": entry, "rules_added": len(rules)}


@app.post("/api/onboarding/reject")
async def reject(request: Request) -> dict:
    body = await request.json()
    key = str(body.get("key", ""))
    if not onboarding.KEY_RE.match(key):
        raise HTTPException(422, "invalid workload key")
    entry = {"key": key, "name": str(body.get("name", ""))[:80],
             "reason": " ".join(str(body.get("reason", "")).split())[:200] or "rejected in review",
             "rejected": time.strftime("%Y-%m-%d")}
    save_registry(onboarding.upsert(registry(), entry, "rejected"))
    return {"rejected": entry}


@app.post("/api/onboarding/baseline")
def baseline(hours: int = WINDOW_HOURS) -> dict:
    """First run: record everything currently known as the approved baseline (a conscious, one-time step)."""
    reg = registry()
    if reg["exists"]:
        raise HTTPException(409, "Baseline already taken: review new workloads one by one")
    snap = snapshot(max(1, min(hours, 168)))
    nodes = {n["id"]: n for n in snap["nodes"]}
    for w in snap["workloads"]:
        role = nodes[w["node"]]["role"] if w.get("node") in nodes else w["kind"]
        role = role if onboarding.TAG_RE.match(role) else w["kind"]
        reg["approved"].append({"key": w["key"], "name": w["name"], "owner": "baseline", "role": role, "tags": [role],
                                "purpose": "present when the baseline was taken", "approved": time.strftime("%Y-%m-%d")})
    save_registry(reg)
    return {"approved": len(reg["approved"])}


def main() -> None:
    import uvicorn
    uvicorn.run("tessera.app:app", host=os.environ.get("TESSERA_HOST", "0.0.0.0"),
                port=int(os.environ.get("TESSERA_PORT", "8080")), proxy_headers=False, access_log=False)


if __name__ == "__main__":
    main()
