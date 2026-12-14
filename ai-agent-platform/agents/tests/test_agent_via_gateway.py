"""The agent runtime talks to the tool gateway, not to tools: a scripted model asks for a tool that is not
granted (refused by the gateway), then a granted one (runs), then answers."""
import asyncio
import importlib
import json
import socket
import threading
import time

import uvicorn
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from test_tool_gateway import TOKENS, policy_text


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def serve(app, port):
    cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    srv = uvicorn.Server(cfg)
    threading.Thread(target=srv.run, daemon=True).start()
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.1).close(); return srv
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("server did not start")


def test_specialist_runs_tools_only_through_gateway(tmp_path, monkeypatch):
    (tmp_path / "policy.yaml").write_text(policy_text())
    audit = tmp_path / "audit"; audit.mkdir()
    monkeypatch.setenv("JARI_TOOL_POLICY", str(tmp_path / "policy.yaml"))
    monkeypatch.setenv("JARI_AUDIT_DIR", str(audit))
    script = iter([
        {"tool_calls": [{"function": {"name": "network_sessions", "arguments": {}}}]},   # not granted to platform
        {"tool_calls": [{"function": {"name": "system_status", "arguments": {}}}]},
        {"content": "All good."}])

    async def chat(request):
        return JSONResponse({"message": {"role": "assistant", **next(script)}})
    oport, gport = free_port(), free_port()
    serve(Starlette(routes=[Route("/api/chat", chat, methods=["POST"])]), oport)
    monkeypatch.setenv("OLLAMA_URL", f"http://127.0.0.1:{oport}")
    monkeypatch.setenv("JARI_TOOL_GATEWAY_URL", f"http://127.0.0.1:{gport}")
    monkeypatch.setenv("JARI_TOOL_GATEWAY_TOKEN", TOKENS["telegram"])
    monkeypatch.setenv("JARI_MCP_PROFILE", "nonexistent")      # if the runtime started tools itself, they would fail
    import jari_mcp.config, jari_mcp.tool_gateway, jari_mcp.agent
    importlib.reload(jari_mcp.config)
    serve(importlib.reload(jari_mcp.tool_gateway).app, gport)
    agent = importlib.reload(jari_mcp.agent)
    spec = dict(agent.registry.get("platform"), tools=["platform_status", "system_status", "network_sessions"])  # over-asks
    monkeypatch.setattr(agent.registry, "get", lambda n: spec)
    out = asyncio.run(agent.run("platform", "status?", channel="telegram", cid="t1"))
    assert out == "All good."
    events = [json.loads(l) for f in audit.glob("agents-*.jsonl") for l in f.read_text().splitlines()]
    gate = [json.loads(l) for f in audit.glob("gateway-*.jsonl") for l in f.read_text().splitlines()]
    assert any(e["event"] == "denied" and e.get("by") == "tool-gateway" and e["tool"] == "network_sessions" for e in events)
    assert any(e.get("event") == "call" and e.get("tool") == "system_status" and e.get("result") == "ok" for e in gate)
    assert any(e.get("event") == "call" and e.get("tool") == "network_sessions" and e.get("decision") == "deny" for e in gate)
    start = next(e for e in events if e["event"] == "start")
    assert start["via"] == "tool-gateway" and "network_sessions" not in start["tools"]   # never offered to the model


def test_require_gateway_fails_closed(monkeypatch):
    monkeypatch.delenv("JARI_TOOL_GATEWAY_URL", raising=False)
    monkeypatch.setenv("JARI_REQUIRE_TOOL_GATEWAY", "1")
    import jari_mcp.agent
    agent = importlib.reload(jari_mcp.agent)
    async def nochat(*a, **k):
        raise AssertionError("no model call expected")
    out = asyncio.run(agent.run_specialist(agent.registry.get("platform"), "x", "c", "telegram", None))
    assert "must use the tool gateway" in out
