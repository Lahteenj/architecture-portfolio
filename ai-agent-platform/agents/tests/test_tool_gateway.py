"""Tool policy + gateway. The end-to-end tests run real jari-mcp tool processes behind the gateway."""
import importlib
import json
import os
from pathlib import Path

import pytest
import yaml

from jari_mcp.policy import Policy, PolicyError, check_args, token_hash

# The policy lives in jari-stack (separation of duties); tests read the real file, wherever it is.
_CANDIDATES = [os.environ.get("JARI_STACK_POLICY", ""), Path(__file__).parents[2] / "platform/policy/tool-policy.yaml",
               Path.home() / "Scripts/jari-stack/policy/tool-policy.yaml",
               Path(__file__).parents[2] / "js/jari-stack/policy/tool-policy.yaml"]
POLICY_SRC = next(Path(p) for p in _CANDIDATES if p and Path(p).is_file())
TOKENS = {"telegram": "tg-" + "a" * 40, "local": "lo-" + "b" * 40, "eval": "ev-" + "c" * 40}


def policy_text(**over) -> str:
    raw = yaml.safe_load(POLICY_SRC.read_text())
    for rt, tok in TOKENS.items():
        raw["runtimes"][rt]["token_sha256"] = token_hash(tok)
    for k, v in over.items():
        raw[k] = v
    return yaml.safe_dump(raw)


@pytest.fixture
def pol():
    return Policy.from_text(policy_text())


def test_shipped_policy_is_valid_and_default_deny():
    p = Policy.from_text(POLICY_SRC.read_text())
    assert p.raw["default"] == "deny"
    assert p.runtime_for("anything") is None          # empty hashes match nothing


def test_runtime_identity_from_token(pol):
    assert pol.runtime_for(TOKENS["telegram"]) == "telegram"
    assert pol.runtime_for("wrong") is None and pol.runtime_for(None) is None


@pytest.mark.parametrize("runtime,agent,tool,args,allow,step", [
    ("telegram", "platform", "system_status", {}, True, "grant"),
    ("telegram", "finance", "list_finance_files", {}, False, "agent"),        # never on telegram
    ("local", "finance", "list_finance_files", {}, True, "grant"),
    ("telegram", "platform", "network_sessions", {}, False, "grant"),       # another agent's tool
    ("telegram", "security", "scan_for_personal_data", {"path": "/data/x.csv"}, True, "grant"),
    ("telegram", "security", "scan_for_personal_data", {"path": "/data/../etc/passwd"}, False, "args"),
    ("telegram", "security", "scan_for_personal_data", {"path": "/etc/passwd"}, False, "args"),
    ("telegram", "security", "hash_file", {"path": "/database"}, False, "args"),   # prefix is a folder, not a string start
    ("telegram", "security", "network_sessions", {"hours": 9999}, False, "args"),
    ("telegram", "research", "ask_local_model", {"prompt": "hi", "model": "huihui_ai/qwen3.5-abliterated:35b"}, False, "args"),
    ("telegram", "research", "ask_local_model", {"prompt": "hi", "model": "gpt-oss:20b"}, True, "grant"),
    ("telegram", "research", "embed_text", {"text": "x"}, False, "grant"),  # exists in the profile, not granted
    (None, "platform", "system_status", {}, False, "runtime"),
])
def test_decisions(pol, runtime, agent, tool, args, allow, step):
    d = pol.decide(runtime, agent, tool, args)
    assert (d.allow, d.step) == (allow, step), d.reason


def test_kill_switch_beats_everything(pol):
    assert pol.decide("local", "platform", "system_status", {}, killed=True).step == "kill"


def test_rate_limit(pol):
    ok = [pol.decide("telegram", "security", "scan_for_personal_data", {}, now=1000 + i).allow for i in range(11)]
    assert ok == [True] * 10 + [False]
    assert pol.decide("telegram", "security", "scan_for_personal_data", {}, now=1100).allow   # window moved on


def test_approval_required_blocks(pol):
    p = Policy.from_text(policy_text(approval_required=["system_status"]))
    assert p.decide("local", "platform", "system_status", {}).step == "approval"


def test_invalid_policies_are_rejected():
    for bad in ({"default": "allow"},
                {"runtimes": {"x": {"token_sha256": "nothex", "agents": []}}},
                {"runtimes": {"x": {"agents": ["ghost"]}}, "agents": {}},
                {"agents": {"a": {"profile": "p", "tools": {"t": {"args": {"x": {"regex": "."}}}}}}}):
        with pytest.raises(PolicyError):
            Policy.from_text(yaml.safe_dump(bad))


def test_check_args_windows_style_traversal():
    assert check_args({"path": "/data\\..\\etc"}, {"path": {"prefix": "/data"}})


# ---------------- gateway, end to end with real tool processes ----------------
@pytest.fixture
def gw(tmp_path, monkeypatch):
    (tmp_path / "policy.yaml").write_text(policy_text())
    audit = tmp_path / "audit"
    audit.mkdir()
    (audit / "agents-2026-12-13.jsonl").write_text(json.dumps({"ts": "2026-12-13T10:00:00", "event": "start",
                                                               "agent": "security"}) + "\n")
    monkeypatch.setenv("JARI_TOOL_POLICY", str(tmp_path / "policy.yaml"))
    monkeypatch.setenv("JARI_AUDIT_DIR", str(audit))
    import jari_mcp.config, jari_mcp.tool_gateway
    importlib.reload(jari_mcp.config)
    mod = importlib.reload(jari_mcp.tool_gateway)
    from starlette.testclient import TestClient
    return TestClient(mod.app), audit


def H(rt):
    return {"Authorization": f"Bearer {TOKENS[rt]}"}


def test_gateway_lists_only_granted_tools(gw):
    c, _ = gw
    r = c.post("/v1/tools/list", json={"agent": "research"}, headers=H("telegram")).json()
    assert r["ok"] and sorted(t["name"] for t in r["tools"]) == ["ask_local_model", "list_local_models"]   # not embed_text


def test_gateway_runs_a_real_tool_and_logs_it(gw):
    c, audit = gw
    r = c.post("/v1/tools/call", json={"agent": "platform", "tool": "system_status", "cid": "abc"}, headers=H("telegram")).json()
    assert r["ok"] and r["decision"] == "allow" and "cpu" in r["output"].lower()
    log = [json.loads(l) for l in (audit / next(p.name for p in audit.glob("gateway-*.jsonl"))).read_text().splitlines()]
    assert any(e.get("event") == "call" and e.get("tool") == "system_status" and e.get("result") == "ok" for e in log)


def test_gateway_denies_and_never_starts_the_tool(gw, monkeypatch):
    c, audit = gw
    import jari_mcp.tool_gateway as tg
    async def boom(*a, **k):
        raise AssertionError("backend must not start for a denied call")
    monkeypatch.setattr(tg, "run_tool", boom)
    r = c.post("/v1/tools/call", json={"agent": "finance", "tool": "list_finance_files"}, headers=H("telegram"))
    assert r.status_code == 403 and r.json()["step"] == "agent"
    r = c.post("/v1/tools/call", json={"agent": "platform", "tool": "system_status"}, headers={"Authorization": "Bearer nope"})
    assert r.status_code == 401
    r = c.post("/v1/tools/call", json={"agent": "security", "tool": "hash_file", "arguments": {"path": "/etc/shadow"}},
               headers=H("telegram"))
    assert r.status_code == 403 and r.json()["step"] == "args"


def test_gateway_assurance_reads_real_audit(gw):
    c, _ = gw
    r = c.post("/v1/tools/call", json={"agent": "assurance", "tool": "audit_review", "arguments": {"hours": 720}},
               headers=H("eval")).json()
    assert r["ok"], r


def test_broken_policy_change_keeps_last_good(gw, tmp_path):
    c, _ = gw
    assert c.get("/healthz").json()["ok"]
    import time as _t
    _t.sleep(0.01)
    (tmp_path / "policy.yaml").write_text("default: allow\n")
    os.utime(tmp_path / "policy.yaml", (_t.time() + 5, _t.time() + 5))
    h = c.get("/healthz").json()
    assert not h["ok"] and "keeping the previous" in h["error"]
    assert c.post("/v1/tools/list", json={"agent": "platform"}, headers=H("local")).json()["ok"]
