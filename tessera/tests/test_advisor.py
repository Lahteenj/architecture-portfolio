import time
from pathlib import Path

import pytest
import yaml

from tessera import advisor, model

ROOT = Path(__file__).resolve().parent.parent / "src/tessera/defaults"


def conn(src, dst, port):
    return {"ts": time.time(), "src": src, "dst": dst, "dport": port, "proto": "tcp", "service": "http",
            "state": "SF", "failed": False, "bytes": 100, "sensor": "core", "source": "zeek"}


@pytest.fixture
def catalog():
    return advisor.load_catalog((ROOT / "catalog.yaml").read_text())


def snap_for(inv, rules, policy, flows):
    s = model.build(inv, flows, [], [], rules, policy, 24)
    return s, {n["id"]: n for n in s["nodes"]}


def test_documented_flow_is_expected_with_docs(inv, rules, policy, catalog):
    s, nodes = snap_for(inv, rules, policy, [conn("172.30.10.20", "172.30.10.10", 11434)])
    a = advisor.assess(s["edges"][0], nodes, s["edges"], catalog)
    assert a["verdict"] == "expected" and a["matches"][0]["id"] == "ollama-api-clients"
    assert any(d["url"].startswith("https://docs.ollama.com") for d in a["matches"][0]["docs"])
    assert "no authentication" in a["matches"][0]["caution"]
    assert a["proposal"]["from"] == "ui" and a["proposal"]["to"] == "ai-model" and a["proposal"]["ports"] == [11434]


def test_specific_beats_generic(inv, rules, policy, catalog):
    s, nodes = snap_for(inv, rules, policy, [conn("172.30.10.10", "172.30.10.5", 3128)])   # ollama -> proxy
    assert advisor.assess(s["edges"][0], nodes, s["edges"], catalog)["verdict"] == "expected"
    s, nodes = snap_for(inv, rules, policy, [conn("172.30.10.10", "172.30.10.30", 5678)])  # ollama -> n8n
    assert advisor.assess(s["edges"][0], nodes, s["edges"], catalog)["verdict"] == "unexpected"


def test_unknown_source_is_blocked_but_fingerprinted(inv, rules, policy, catalog):
    flows = [conn(ip, d, p) for ip in ("172.30.10.131", "172.30.10.62") for d, p in
             (("172.30.10.10", 11434), ("172.30.10.20", 8080), ("172.30.10.30", 5678))]
    s, nodes = snap_for(inv, rules, policy, flows)
    e = next(x for x in s["edges"] if x["src"].startswith("unknown") and x["dst"] == "ollama")
    a = advisor.assess(e, nodes, s["edges"], catalog)
    assert a["proposal"] is None and "not identified" in a["blocked"]
    assert a["fingerprint"]["role"] == "comms-agent" and a["fingerprint"]["score"] == 1.0


def test_traffic_tags_never_offered_as_selectors(inv, rules, policy):
    s, nodes = snap_for(inv, rules, policy, [conn("172.30.10.62", "172.30.10.10", 11434)])
    opts = advisor.selector_options(nodes["telegram-bridge"])
    assert "comms-agent" in opts and "name:telegram-bridge" in opts
    assert "model-client" not in opts and "internet-consumer" not in opts


def test_validate_rule_refuses_wildcards_and_unknowns():
    with pytest.raises(ValueError):
        advisor.validate_rule({"name": "x", "from": "*", "to": "ai-model", "ports": [1]})
    with pytest.raises(ValueError):
        advisor.validate_rule({"name": "x", "from": "unknown-1", "to": "ai-model", "ports": [1]})
    with pytest.raises(ValueError):
        advisor.validate_rule({"name": "x y", "from": "a", "to": "b", "ports": [1]})
    with pytest.raises(ValueError):
        advisor.validate_rule({"name": "x", "from": "a", "to": "b", "ports": ["80"]})
    r = advisor.validate_rule({"name": "a-to-b", "from": "a", "to": "b", "ports": [80, 80], "reason": "ok\n# injected"})
    assert r["ports"] == [80] and "\n" not in r["reason"] and "#" not in r["reason"]


def test_append_rule_keeps_comments_and_adds_exactly_one():
    text = (ROOT / "policy.yaml").read_text()
    before = len(yaml.safe_load(text)["rules"])
    new = advisor.append_rule(text, {"name": "a-to-b", "from": "a", "to": "b", "ports": [80], "reason": "test"})
    assert new.startswith(text.split("\n")[0]) and "# added in Tessera UI" in new
    assert len(model.load_policy(new)["rules"]) == before + 1
    assert advisor.append_rule("mode: observe\nrules: []\n", {"name": "n", "from": "a", "to": "b", "ports": [1], "reason": ""}).count("- {") == 1


def test_allow_endpoint(tmp_path, monkeypatch, inv):
    monkeypatch.setenv("TESSERA_ALLOWED_HOSTS", "localhost:8088")
    import importlib
    import tessera.config
    importlib.reload(tessera.config)
    import tessera.app as tapp
    importlib.reload(tapp)
    monkeypatch.setattr(tapp, "CONFIG_DIR", tmp_path)
    tapp.inv = inv
    from fastapi.testclient import TestClient
    c = TestClient(tapp.app, base_url="http://localhost:8088")
    body = {"name": "x-to-y", "from": "ui", "to": "ai-model", "ports": [11434]}
    assert c.post("/api/policy/allow", json=body).status_code == 403          # no custom header
    r = c.post("/api/policy/allow", json=body, headers={"x-tessera-request": "1"})
    assert r.status_code == 200 and "x-to-y" in (tmp_path / "policy.yaml").read_text()
    bad = c.post("/api/policy/allow", json={**body, "from": "*"}, headers={"x-tessera-request": "1"})
    assert bad.status_code == 422
