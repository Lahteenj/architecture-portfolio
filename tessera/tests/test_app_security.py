import os

import pytest


@pytest.fixture
def client(tmp_path, monkeypatch, inv):
    monkeypatch.setenv("TESSERA_ALLOWED_HOSTS", "localhost:8088")
    import importlib
    import tessera.config
    importlib.reload(tessera.config)
    import tessera.app as tapp
    importlib.reload(tapp)
    monkeypatch.setattr(tapp, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(tapp, "LOGS_DIR", tmp_path / "logs")
    monkeypatch.setattr(tapp, "PANOS_DIR", tmp_path / "panos")
    tapp.inv = inv
    from fastapi.testclient import TestClient
    return TestClient(tapp.app, base_url="http://localhost:8088")


def test_rebinding_host_refused(client):
    assert client.get("/api/health", headers={"host": "attacker.example:8088"}).status_code == 421


def test_write_needs_custom_header(client):
    assert client.put("/api/config/policy", content="rules: []").status_code == 403


def test_cross_origin_write_refused(client):
    r = client.put("/api/config/policy", content="rules: []",
                   headers={"x-tessera-request": "1", "origin": "https://attacker.example"})
    assert r.status_code == 403


def test_preflight_never_allowed(client):
    assert client.options("/api/config/policy").status_code == 403


def test_invalid_policy_not_saved(client, tmp_path):
    r = client.put("/api/config/policy", content="rules: 7", headers={"x-tessera-request": "1"})
    assert r.status_code == 422 and not (tmp_path / "policy.yaml").exists()


def test_valid_policy_saved_and_security_headers(client, tmp_path):
    r = client.put("/api/config/policy", content="rules: [{from: a, to: b, ports: [1]}]",
                   headers={"x-tessera-request": "1", "origin": "http://localhost:8088"})
    assert r.status_code == 200 and (tmp_path / "policy.yaml").exists()
    h = client.get("/api/snapshot").headers
    assert "script-src 'self'" in h["content-security-policy"] and h["x-frame-options"] == "DENY"
