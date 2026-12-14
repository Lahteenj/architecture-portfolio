"""jari-tool-gateway: the only component that runs agent tools.

Agent runtimes (telegram-bridge, agent.cmd, eval) hold no data and start no tools. They call this gateway
with their runtime token; the gateway evaluates the tool policy (jari_mcp.policy), and only then runs the
tool in a fresh jari-mcp process restricted to the agent's profile. Every decision, allow or deny, is
written to /audit/gateway-YYYY-MM-DD.jsonl, apart from the agents' own audit trail, so the assurance agent
can compare what agents say they did with what the gateway let them do.

    POST /v1/tools/list   {"agent": "security"}                                   -> granted tools + schemas
    POST /v1/tools/call   {"agent", "tool", "arguments", "cid", "step"}           -> {"ok", "output"} or a denial
    GET  /healthz                                                                  -> {"ok", "policy"}
Authorization: Bearer <runtime token>. The policy stores only SHA-256 hashes of tokens.

Design choices:
* A fresh tool process per call: no state can leak from one agent's call into another's. Costs ~0.5 s.
* The backend jari-mcp also enforces JARI_MCP_PROFILE, so a policy mistake still cannot reach another
  domain's tools (defence in depth).
* The policy file is re-read when it changes; a broken file keeps the last good policy and is reported.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import time
from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from jari_mcp.config import AUDIT_DIR, KILL_SWITCH
from jari_mcp.policy import Policy, PolicyError
from jari_mcp.redact import redact

log = logging.getLogger("tool-gateway")
POLICY_FILE = Path(os.environ.get("JARI_TOOL_POLICY", "/policy/tool-policy.yaml"))
BACKEND_CMD = os.environ.get("JARI_TOOL_BACKEND", "jari-mcp")
CALL_TIMEOUT = float(os.environ.get("JARI_TOOL_TIMEOUT", "120"))
SCHEMA_TTL = 300
MAX_BODY = 64 * 1024


class State:
    def __init__(self) -> None:
        self.policy: Policy | None = None
        self.mtime = 0.0
        self.error = ""
        self.schemas: dict[str, tuple[float, list[dict]]] = {}

    def current(self) -> Policy | None:
        try:
            m = POLICY_FILE.stat().st_mtime
        except OSError as e:
            self.error = f"policy file unreadable: {e}"
            return self.policy
        if m != self.mtime:
            try:
                self.policy = Policy.load(POLICY_FILE)
                self.error = ""
                decision_log({"event": "policy_loaded", "policy": self.policy.version})
            except (PolicyError, OSError, ValueError) as e:
                self.error = f"policy rejected, keeping the previous one: {e}"
                decision_log({"event": "policy_rejected", "reason": str(e)[:300]})
            self.mtime = m
        return self.policy


STATE = State()


def decision_log(rec: dict) -> None:
    line = json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), **rec}, ensure_ascii=False, default=str)
    print(line, file=sys.stderr, flush=True)
    try:
        with open(AUDIT_DIR / f"gateway-{time.strftime('%Y-%m-%d')}.jsonl", "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def _bearer(request: Request) -> str | None:
    h = request.headers.get("authorization", "")
    return h[7:].strip() if h.lower().startswith("bearer ") else None


async def _body(request: Request) -> dict:
    raw = await request.body()
    if len(raw) > MAX_BODY:
        raise ValueError("request too large")
    data = json.loads(raw or b"{}")
    if not isinstance(data, dict):
        raise ValueError("JSON object expected")
    return data


# ---------- backend: one fresh jari-mcp process per call, restricted to the agent's profile ----------
async def _with_backend(profile: str, fn):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    env = dict(os.environ, JARI_MCP_PROFILE=profile)
    env.pop("JARI_TOOL_GATEWAY_TOKEN", None)
    params = StdioServerParameters(command=BACKEND_CMD, env=env)
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        return await fn(session)


async def tool_schemas(profile: str) -> list[dict]:
    hit = STATE.schemas.get(profile)
    if hit and time.time() - hit[0] < SCHEMA_TTL:
        return hit[1]

    async def fetch(s):
        return [{"name": t.name, "description": t.description or "",
                 "input_schema": t.input_schema or {"type": "object", "properties": {}}}
                for t in (await s.list_tools()).tools]
    tools = await asyncio.wait_for(_with_backend(profile, fetch), CALL_TIMEOUT)
    STATE.schemas[profile] = (time.time(), tools)
    return tools


async def run_tool(profile: str, tool: str, args: dict) -> tuple[bool, str]:
    async def call(s):
        res = await s.call_tool(tool, args)
        return (not res.is_error), "\n".join(c.text for c in res.content if hasattr(c, "text"))
    return await asyncio.wait_for(_with_backend(profile, call), CALL_TIMEOUT)


# ---------- HTTP ----------
def _deny(status: int, d: dict) -> JSONResponse:
    return JSONResponse({"ok": False, **d}, status_code=status)


async def healthz(request: Request) -> JSONResponse:
    p = STATE.current()
    return JSONResponse({"ok": p is not None and not STATE.error, "policy": p.version if p else None,
                         "error": STATE.error or None})


async def list_tools(request: Request) -> JSONResponse:
    p = STATE.current()
    if p is None:
        return _deny(503, {"reason": STATE.error or "no policy loaded"})
    try:
        body = await _body(request)
    except (ValueError, json.JSONDecodeError) as e:
        return _deny(400, {"reason": str(e)})
    runtime, agent = p.runtime_for(_bearer(request)), str(body.get("agent", ""))[:64]
    if not runtime:
        decision_log({"event": "list", "decision": "deny", "reason": "unknown or missing runtime token", "agent": agent})
        return _deny(401, {"reason": "unknown or missing runtime token"})
    if not p.may_run(runtime, agent):
        decision_log({"event": "list", "decision": "deny", "runtime": runtime, "agent": agent,
                      "reason": "runtime may not run this agent"})
        return _deny(403, {"reason": f"runtime '{runtime}' may not run agent '{agent}'"})
    granted = set(p.granted_tools(agent))
    tools = [t for t in await tool_schemas(p.agent(agent)["profile"]) if t["name"] in granted]
    missing = sorted(granted - {t["name"] for t in tools})
    decision_log({"event": "list", "decision": "allow", "runtime": runtime, "agent": agent, "policy": p.version,
                  "tools": [t["name"] for t in tools], **({"granted_but_missing": missing} if missing else {})})
    return JSONResponse({"ok": True, "runtime": runtime, "policy": p.version, "tools": tools})


async def call_tool(request: Request) -> JSONResponse:
    t0 = time.perf_counter()
    p = STATE.current()
    if p is None:
        return _deny(503, {"reason": STATE.error or "no policy loaded"})
    try:
        body = await _body(request)
    except (ValueError, json.JSONDecodeError) as e:
        return _deny(400, {"reason": str(e)})
    agent, tool = str(body.get("agent", ""))[:64], str(body.get("tool", ""))[:64]
    args = body.get("arguments") or {}
    if not isinstance(args, dict):
        return _deny(400, {"reason": "arguments must be an object"})
    runtime = p.runtime_for(_bearer(request))
    ctx = {"cid": str(body.get("cid", ""))[:32], "step": body.get("step"), "policy": p.version,
           "args": json.dumps(args, ensure_ascii=False, default=str)[:300]}
    d = p.decide(runtime, agent, tool, args, killed=KILL_SWITCH.exists())
    if not d.allow:
        decision_log({"event": "call", **d.as_dict(), **ctx})
        return _deny(401 if d.step == "runtime" else 403, d.as_dict())
    try:
        ok, out = await run_tool(p.agent(agent)["profile"], tool, args)
    except Exception as e:  # noqa: BLE001 - the backend failing is reported, never hidden
        decision_log({"event": "call", **d.as_dict(), **ctx, "result": "backend_error", "error": type(e).__name__,
                      "ms": round((time.perf_counter() - t0) * 1000)})
        return JSONResponse({"ok": False, **d.as_dict(), "output": f"tool backend failed ({type(e).__name__})"},
                            status_code=502)
    out = out[:p.max_output()]
    hits = None
    if p.runtime(runtime).get("external") and (p.agent(agent) or {}).get("data_class") == "confidential":
        out, hits = redact(out)
    decision_log({"event": "call", **d.as_dict(), **ctx, "result": "ok" if ok else "tool_error", "chars": len(out),
                  "ms": round((time.perf_counter() - t0) * 1000), **({"redacted": hits} if hits else {})})
    return JSONResponse({"ok": ok, **d.as_dict(), "output": out})


app = Starlette(routes=[Route("/healthz", healthz), Route("/v1/tools/list", list_tools, methods=["POST"]),
                       Route("/v1/tools/call", call_tool, methods=["POST"])])


def main() -> None:
    import uvicorn
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    if STATE.current() is None:
        sys.exit(f"tool-gateway: no valid policy at {POLICY_FILE}: {STATE.error}")
    uvicorn.run(app, host=os.environ.get("JARI_TOOL_GATEWAY_HOST", "0.0.0.0"),
                port=int(os.environ.get("JARI_TOOL_GATEWAY_PORT", "8040")), log_level="warning", access_log=False)


if __name__ == "__main__":
    main()
