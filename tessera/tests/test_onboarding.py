import json
import shutil
import time
from pathlib import Path

import pytest

from tessera import advisor, model, onboarding as ob
from tessera.sources import azure, panos, panos_config

FIX = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).resolve().parent.parent / "src/tessera/defaults"


def conn(src, dst, port):
    return {"ts": time.time(), "src": src, "dst": dst, "dport": port, "proto": "tcp", "service": "http",
            "state": "SF", "failed": False, "bytes": 10, "sensor": "core", "source": "zeek"}


def test_workload_keys():
    assert ob.workload_key({"name": "ollama", "labels": {"com.docker.compose.project": "jari-stack",
                                                          "com.docker.compose.service": "ollama"}}) == "compose:jari-stack/ollama"
    assert ob.workload_key({"name": "eager_turing", "image": "jari-mcp:latest", "labels": {}}) == "image:jari-mcp"
    assert ob.workload_key({"name": "eager_turing", "image": "ghcr.io/x/y:1.2", "labels": {}}) == "image:ghcr.io/x/y"
    assert ob.workload_key({"name": "claw-agent", "image": "openclaw", "labels": {}}) == "name:claw-agent"


def test_validate_approval():
    e = ob.validate_approval({"key": "name:claw-agent", "role": "lab-agent", "tags": ["lab"], "owner": "jari", "purpose": "x\ny"})
    assert e["tags"] == ["lab-agent", "lab"] and "\n" not in e["purpose"]
    for bad in ({"key": "evil", "role": "x"}, {"key": "name:a", "role": "two words"}, {"key": "name:a", "role": "unknown-x"}):
        with pytest.raises(ValueError):
            ob.validate_approval(bad)


def build(inv, rules, policy, reg, zk=(), pa=(), cfg=None, az=None):
    cat = advisor.load_catalog((ROOT / "catalog.yaml").read_text())
    return model.build(inv, list(zk), [], list(pa), rules, policy, 24, fw_config=cfg, registry=reg, azure=az,
                       catalog=cat, assess_fn=advisor.assess)


def test_all_kinds_and_pending_events(inv, rules, policy, tmp_path):
    for f in ("panos-traffic.csv", "panos-config.xml"):
        shutil.copy(FIX / f, tmp_path / f)
    pa = panos.read_logs(tmp_path, 24 * 365)
    cfg = panos_config.read_configs(tmp_path)
    (tmp_path / "azure-vms.json").write_text(json.dumps([{"id": "/subscriptions/0/rg/vm1", "name": "web-01", "resourceGroup": "rg",
        "location": "westeurope", "powerState": "VM running", "privateIps": "10.1.0.4", "publicIps": "203.0.113.23",
        "hardwareProfile": {"vmSize": "B2s"}, "storageProfile": {"osDisk": {"osType": "Linux"}}}]))
    az = azure.read_inventory(tmp_path)
    reg = ob.load_registry("approved:\n- {key: 'compose:jari-stack/ollama', role: ai-model, owner: jari, tags: [ai-model, llm]}\n")
    s = build(inv, rules, policy, reg, zk=[conn("172.30.10.62", "172.30.10.10", 11434)], pa=pa, cfg=cfg, az=az)
    kinds = {w["kind"] for w in s["workloads"]}
    assert kinds == {"container", "onprem", "azure"}
    laptop = next(w for w in s["workloads"] if w["key"] == "host:192.168.1.20")
    assert laptop["name"] == "laptop"                              # named from the firewall's address object
    vm = next(w for w in s["workloads"] if w["kind"] == "azure")
    assert vm["public"] and vm["status"] == "pending"
    ollama = next(n for n in s["nodes"] if n["id"] == "ollama")
    assert ollama["onboarding"] == "approved" and "llm" in ollama["tag_names"]
    assert any(t["source"] == "approved" for t in ollama["tags"])
    assert any(e["source"] == "onboarding" and "web-01" in e["title"] for e in s["events"])
    assert s["stats"]["pending"] == sum(1 for w in s["workloads"] if w["status"] == "pending")
    tb = next(w for w in s["workloads"] if w["name"] == "telegram-bridge")
    assert tb["rules"] and tb["rules"][0]["rule"]["from"] == "@self"


def test_first_run_has_no_event_flood(inv, rules, policy):
    s = build(inv, rules, policy, ob.load_registry(None))
    assert s["baseline_needed"] and not [e for e in s["events"] if e["source"] == "onboarding"]


def test_api_baseline_then_approve_with_rules(tmp_path, monkeypatch, inv):
    monkeypatch.setenv("TESSERA_ALLOWED_HOSTS", "localhost:8088")
    import importlib
    import tessera.config
    importlib.reload(tessera.config)
    import tessera.app as tapp
    importlib.reload(tapp)
    for name in ("CONFIG_DIR",):
        monkeypatch.setattr(tapp, name, tmp_path)
    monkeypatch.setattr(tapp, "LOGS_DIR", tmp_path / "nologs")
    monkeypatch.setattr(tapp, "INVENTORY_DIR", tmp_path / "noinv")
    tapp.inv = inv
    from fastapi.testclient import TestClient
    c = TestClient(tapp.app, base_url="http://localhost:8088")
    h = {"x-tessera-request": "1"}
    r = c.post("/api/onboarding/baseline", headers=h)
    assert r.status_code == 200 and r.json()["approved"] >= 9
    assert c.post("/api/onboarding/baseline", headers=h).status_code == 409
    body = {"key": "name:claw-agent", "name": "claw-agent", "role": "lab-agent", "owner": "jari",
            "rules": [{"from": "@self", "to": "egress-gateway", "ports": [3128]}]}
    r = c.post("/api/onboarding/approve", json=body, headers=h)
    assert r.status_code == 200 and r.json()["rules_added"] == 1
    assert "lab-agent-to-egress-gateway" in (tmp_path / "policy.yaml").read_text()
    assert "claw-agent" in (tmp_path / "workloads.yaml").read_text()
    bad = c.post("/api/onboarding/approve", json={**body, "rules": [{"from": "@self", "to": "*", "ports": [1]}]}, headers=h)
    assert bad.status_code == 422
    r = c.post("/api/onboarding/reject", json={"key": "name:claw-agent", "reason": "not mine"}, headers=h)
    assert r.status_code == 200 and "rejected:" in (tmp_path / "workloads.yaml").read_text()


def test_every_kind_of_key_round_trips_through_the_registry():
    keys = ["compose:jari-stack/ollama", "image:jari-mcp", "name:claw-agent", "host:192.168.1.20",
            "azure:/subscriptions/0000/resourcegroups/rg-lab/providers/microsoft.compute/virtualmachines/web-01"]
    reg = ob.load_registry(None)
    for k in keys:
        reg = ob.upsert(reg, {"key": k, "role": "x", "tags": ["x"]}, "approved")
    again = ob.load_registry(ob.dump_registry(reg))
    assert sorted(e["key"] for e in again["approved"]) == sorted(keys)


def test_firewall_object_and_perimeter_edges(inv, rules, policy, tmp_path):
    shutil.copy(FIX / "panos-traffic.csv", tmp_path / "t.csv")
    shutil.copy(FIX / "panos-config.xml", tmp_path / "c.xml")
    pa = panos.read_logs(tmp_path, 24 * 365)
    cfg = panos_config.read_configs(tmp_path)
    s = model.model_build = model.build(inv, [], [], pa, rules, policy, 24, fw_config=cfg, registry=ob.load_registry(None),
                                        host_lan_ip="192.168.1.20")
    fw = next(n for n in s["nodes"] if n["id"] == "firewall")
    assert fw["parent"] == "perimeter" and fw["fw"]["rules"] == 5
    host = next(n for n in s["nodes"] if n["id"] == "host")
    assert host["name"].startswith("Docker host")
    per = [e for e in s["edges"] if e.get("kind") == "perimeter"]
    assert per and all(e["verdict"] == "perimeter" for e in per)
    assert s["stats"]["violations"] == 0                       # firewall flows never count as policy violations
    assert {z["id"] for z in s["zones"]} >= {"home-lan", "perimeter"}


def test_blocked_inbound_is_noise_not_events(inv, rules, policy):
    base = {"type": "TRAFFIC", "app": "", "rule": "deny-all", "bytes": 0, "severity": "", "threat": "", "ts": 1.0e9}
    pa = [dict(base, src="203.0.113.9", dst="192.168.1.1", dport=p, action="deny", from_zone="untrust", to_zone="trust") for p in range(20, 40)]
    pa.append(dict(base, src="198.51.100.7", dst="192.168.1.5", dport=443, action="allow", from_zone="untrust", to_zone="trust"))
    s = model.build(inv, [], [], pa, rules, policy, 24, registry=ob.load_registry(None))
    assert s["stats"]["inbound_blocked"] == 20
    assert s["noise"]["scanners"] == 1 and s["noise"]["top_sources"][0]["ip"] == "203.0.113.9"
    assert not any("203.0.113.9" in e["title"] for e in s["events"])     # noise stays out of Events


def test_allowed_inbound_is_flagged(inv, rules, policy):
    base = {"type": "TRAFFIC", "app": "ssl", "rule": "publish-web", "bytes": 500, "severity": "", "threat": "", "ts": 1.0e9}
    pa = [dict(base, src="198.51.100.7", dst="192.168.1.5", dport=443, action="allow", from_zone="untrust", to_zone="dmz")] * 3
    s = model.build(inv, [], [], pa, rules, policy, 24, registry=ob.load_registry(None))
    ev = [e for e in s["events"] if e["title"].startswith("Inbound from internet ALLOWED")]
    assert len(ev) == 1 and ev[0]["severity"] == "high" and "(3x)" in ev[0]["title"]
    assert s["stats"]["inbound_blocked"] == 0


def test_docker_generated_names():
    assert model.is_docker_generated("gallant_dhawan", {})
    assert not model.is_docker_generated("gallant_dhawan", {"com.docker.compose.project": "x"})
    assert not model.is_docker_generated("telegram-bridge", {})
    assert model.display_name("gallant_dhawan", "jari-mcp:latest", {}) == "jari-mcp · gallant_dhawan"
    assert model.display_name("gallant_dhawan", "jari-mcp:latest", {"tessera.name": "jari-mcp-desktop"}) == "jari-mcp-desktop"


def test_stale_unknown_gets_behaviour_hint():
    import time as _t
    now = _t.time()
    nodes = {"a": {"id": "a", "name": "telegram-bridge", "kind": "container"},
             "u": {"id": "u", "name": "unknown 172.30.10.131", "kind": "container", "ephemeral": True},
             "o": {"id": "o", "name": "ollama", "kind": "container"}, "n": {"id": "n", "name": "n8n", "kind": "container"}}
    e = lambda s, d, p, t: {"src": s, "dst": d, "dport": p, "last": t}
    edges = [e("a", "o", 11434, now), e("a", "n", 5678, now), e("u", "o", 11434, now - 6 * 3600), e("u", "n", 5678, now - 6 * 3600)]
    model._identify_stale(nodes, edges)
    assert nodes["u"]["stale"] and nodes["u"]["likely"]["like"] == "telegram-bridge"


def test_paths_events_and_redundancy(tmp_path):
    import sys
    sys.path.insert(0, str(FIX.parent))
    import make_paths_fixture
    from tessera.sources import paths as pth
    (tmp_path / "latest.json").write_text(__import__("json").dumps(make_paths_fixture.build()))
    p = pth.read_paths(tmp_path)
    assert not p["stale"]
    g = next(t for t in p["targets"] if t["name"] == "Google DNS")
    assert g["redundant_hops"] == 3
    gh = next(t for t in p["targets"] if t["name"] == "GitHub")
    assert "198.51.100.14" in gh["gone"]
    ev = pth.path_events(p)
    down = [e for e in ev if e["severity"] == "high"]
    assert len(down) == 1 and "Telegram" in down[0]["title"] and "203.0.113.11" in down[0]["detail"]
    assert any("Route to GitHub changed" in e["title"] for e in ev)


def test_fault_is_where_the_excess_persists():
    from tessera.sources.paths import locate_fault
    def minute(extra_at=None, extra=0.0, loss_at=None):
        hops = [[1, "a", 1.0, 0], [2, "b", 3.0, 0], [3, None, None, 100], [4, "d", 9.0, 0], [5, "e", 12.0, 0], [6, "f", 14.0, 0]]
        for h in hops:
            if extra_at and h[0] >= extra_at[0] and h[0] <= extra_at[1] and h[2] is not None:
                h[2] += extra
            if loss_at and h[0] >= loss_at and h[1]:
                h[3] = 40
        return hops
    base = [minute() for _ in range(40)]
    assert locate_fault(base + [minute()] * 3)["state"] == "ok"
    f = locate_fault(base + [minute(extra_at=(4, 6), extra=30)] * 3)          # rises at 4, carried to 6
    assert f["state"] == "fault" and f["ttl"] == 4 and f["kind"] == "latency"
    assert locate_fault(base + [minute(extra_at=(4, 4), extra=40)] * 3)["state"] == "ok"   # slow router only
    f = locate_fault(base + [minute(loss_at=5)] * 3)
    assert f["state"] == "fault" and f["kind"] == "loss" and f["ttl"] == 5
    assert locate_fault(base[:10])["state"] == "learning"


def test_probe_targets_validation_and_save(tmp_path):
    from tessera.sources import targets as T
    ok = T.validate([{"name": "Microsoft 365", "host": "Outlook.Office365.com.", "port": "443"}, {"name": "dns", "host": "9.9.9.9", "hops": "TCP"}])
    assert ok[0] == {"name": "Microsoft 365", "host": "outlook.office365.com", "port": 443, "hops": "icmp"} and ok[1]["hops"] == "tcp"
    for bad in ([{"name": "x", "host": "-p 1 x"}], [{"name": "x", "host": "a b"}], [{"name": "x", "host": "a.b", "port": 0}],
                [{"name": "x", "host": "a.b"}, {"name": "X", "host": "c.d"}], [{"name": "x;rm", "host": "a.b"}],
                [{"name": f"t{i}", "host": "a.b"} for i in range(21)], {"name": "x"}):
        with pytest.raises(ValueError):
            T.validate(bad)
    T.save(tmp_path, ok)
    assert T.load(tmp_path) == ok
