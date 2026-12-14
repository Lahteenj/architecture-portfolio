import time

from tessera import model


def conn(src, dst, port, state="SF", nbytes=100, ts=None):
    return {"ts": ts or time.time(), "src": src, "dst": dst, "dport": port, "proto": "tcp", "service": "http",
            "state": state, "failed": state in ("S0", "REJ"), "bytes": nbytes, "sensor": "core", "source": "zeek"}


def build(inv, rules, policy, zeek, squid=(), panos=()):
    return model.build(inv, list(zeek), list(squid), list(panos), rules, policy, 24)


def node(snap, nid):
    return next(n for n in snap["nodes"] if n["id"] == nid)


def test_name_and_traffic_tags_with_provenance(inv, rules, policy):
    snap = build(inv, rules, policy, [conn("172.30.10.62", "172.30.10.10", 11434), conn("172.30.10.62", "172.30.10.5", 3128)])
    tb = node(snap, "telegram-bridge")
    src = {t["tag"]: t["source"] for t in tb["tags"]}
    assert src["comms-agent"] == "name" and src["agent-runtime"] == "image"
    assert src["model-client"] == "traffic" and src["internet-consumer"] == "traffic"
    assert tb["role"] == "comms-agent"


def test_egress_proxy_is_not_flagged_direct_internet(inv, rules, policy):
    snap = build(inv, rules, policy, [conn("172.30.30.5", "198.51.100.110", 443)])
    assert "direct-internet" not in node(snap, "egress-proxy")["tag_names"]
    assert not [e for e in snap["events"] if e["severity"] == "critical"]


def test_direct_internet_from_core_is_critical(inv, rules, policy):
    snap = build(inv, rules, policy, [conn("172.30.10.20", "203.0.113.34", 443)])
    assert "direct-internet" in node(snap, "open-webui")["tag_names"]
    assert any(e["severity"] == "critical" and "directly" in e["title"] for e in snap["events"])


def test_policy_verdicts(inv, rules, policy):
    snap = build(inv, rules, policy, [conn("172.30.10.62", "172.30.10.10", 11434),     # allowed
                                      conn("172.30.10.10", "172.30.10.30", 5678)])      # ollama -> n8n: not allowed
    v = {(e["src"], e["dst"]): e["verdict"] for e in snap["edges"]}
    assert v[("telegram-bridge", "ollama")] == "allowed"
    assert v[("ollama", "n8n")] == "violation"
    assert snap["stats"]["violations"] == 1


def test_ephemeral_container_named_from_history(inv, rules, policy):
    inv.ip_history["172.30.10.131"] = {"name": "eager_turing", "image": "jari-mcp:latest", "last_seen": time.time(), "network": "ai-core"}
    snap = build(inv, rules, policy, [conn("172.30.10.131", "172.30.10.10", 11434)])
    n = node(snap, "eager_turing")
    assert n["ephemeral"] and "agent-runtime" in n["tag_names"]
    assert snap["edges"][0]["verdict"] == "allowed"


def test_unknown_ip_in_known_network_is_visible(inv, rules, policy):
    snap = build(inv, rules, policy, [conn("172.30.10.200", "172.30.10.10", 11434)])
    assert node(snap, "unknown 172.30.10.200")["parent"] == "ai-core"


def test_gateway_zones(inv, rules, policy):
    snap = build(inv, rules, policy, [conn("172.30.20.1", "172.30.20.2", 3000)])
    assert node(snap, "edge-proxy")["parent"] == "ai-edge"
    assert node(snap, "egress-proxy")["parent"] == "ai-egress"
    assert snap["edges"][0]["src"] == "host" and snap["edges"][0]["verdict"] == "allowed"


def test_proposed_policy_round_trips_and_skips_failed(inv, rules, policy):
    snap = build(inv, rules, policy, [conn("172.30.10.62", "172.30.10.10", 11434),
                                      conn("172.30.10.30", "172.30.10.5", 3128, state="S0")])
    nodes = {n["id"]: n for n in snap["nodes"]}
    text = model.propose_policy(snap["edges"], nodes)
    p = model.load_policy(text)
    assert [(r["from"], r["to"], r["ports"]) for r in p["rules"]] == [("comms-agent", "ai-model", [11434])]


def test_squid_denied_becomes_event(inv, rules, policy):
    sq = [{"ts": time.time(), "client": "172.30.10.20", "host": "update.example", "method": "CONNECT", "status": "403",
           "denied": True, "bytes": 0, "source": "squid"}]
    snap = build(inv, rules, policy, [], squid=sq)
    assert any("update.example" in e["title"] for e in snap["events"])
    assert node(snap, "open-webui")["egress"][0]["denied"] == 1


def test_bad_rules_and_policy_are_rejected():
    import pytest
    with pytest.raises(Exception):
        model.load_rules("name_rules: [{match: '(', tags: [x]}]")
    with pytest.raises(ValueError):
        model.load_policy("rules: [{from: a, to: b, ports: [web]}]")


def test_unmonitored_container_with_route_out(inv, rules, policy):
    inv.networks.append({"name": "ai-agent_default", "internal": False, "subnets": ["172.19.0.0/16"], "gateways": [], "driver": "bridge"})
    inv.containers.append({"id": "x", "name": "claw-agent", "image": "openclaw:latest", "state": "running", "status": "Up",
                           "labels": {}, "networks": {"ai-agent_default": "172.19.0.2"}, "ports": [], "project": "ai-agent", "service": "claw"})
    snap = build(inv, rules, policy, [conn("172.30.10.62", "172.30.10.10", 11434)])
    assert any("Unmonitored" in e["title"] and e["node"] == "claw-agent" for e in snap["events"])
    assert "unmonitored" in node(snap, "claw-agent")["tag_names"]
    assert "unmonitored" not in node(snap, "egress-proxy")["tag_names"]


def test_configured_host_ip(inv, rules, policy, monkeypatch):
    monkeypatch.setattr("tessera.inventory.HOST_IPS", {"172.30.20.128"})
    snap = build(inv, rules, policy, [conn("172.30.20.128", "172.30.20.2", 5678)])
    assert snap["edges"][0]["src"] == "host" and snap["edges"][0]["verdict"] == "allowed"
