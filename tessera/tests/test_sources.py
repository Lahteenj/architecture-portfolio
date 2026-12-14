import json
import os
import shutil
import time
from pathlib import Path

from tessera.sources import panos, squid, zeek

FIX = Path(__file__).parent / "fixtures"


def test_panos_csv_export_and_syslog(tmp_path):
    for f in ("panos-traffic.csv", "panos-syslog.log"):
        shutil.copy(FIX / f, tmp_path / f)
    recs = panos.read_logs(tmp_path, 24 * 365 * 10)
    threats = {r["threat"]: r for r in recs if r["type"] == "THREAT"}
    assert "Apache Log4j Remote Code Execution Vulnerability" in threats
    assert threats["Apache Log4j Remote Code Execution Vulnerability"]["severity"] == "critical"
    sys_threat = next(r for r in recs if r["type"] == "THREAT" and r["dport"] == 53)
    assert sys_threat["threat"].startswith("Suspicious DNS Query") and sys_threat["severity"] == "high"
    deny = next(r for r in recs if r["action"] == "deny")
    assert (deny["src"], deny["dport"], deny["from_zone"], deny["to_zone"]) == ("203.0.113.50", 22, "untrust", "trust")


def test_zeek_reads_json_and_skips_noise(tmp_path):
    d = tmp_path / "zeek" / "core"
    d.mkdir(parents=True)
    now = time.time()
    lines = [{"ts": now, "id.orig_h": "172.30.10.62", "id.orig_p": 1, "id.resp_h": "172.30.10.10", "id.resp_p": 11434,
              "proto": "tcp", "conn_state": "SF", "orig_bytes": 10, "resp_bytes": 20},
             {"ts": now, "id.orig_h": "fe80::1", "id.orig_p": 0, "id.resp_h": "ff02::16", "id.resp_p": 0, "proto": "icmp"},
             {"ts": now - 90000, "id.orig_h": "172.30.10.1", "id.orig_p": 1, "id.resp_h": "172.30.10.2", "id.resp_p": 1, "proto": "tcp"}]
    (d / "conn.log").write_text("\n".join(json.dumps(x) for x in lines) + "\nnot json\n")
    out = zeek.read_conns(tmp_path, 24)
    assert len(out) == 1 and out[0]["bytes"] == 30 and out[0]["sensor"] == "core"


def test_squid_utc_and_error_urls(tmp_path):
    d = tmp_path / "squid"
    d.mkdir()
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    rows = [{"ts": now, "client": "172.30.10.62", "method": "CONNECT", "url": "api.telegram.org:443", "result": "TCP_TUNNEL", "bytes": 5},
            {"ts": now, "client": "172.30.10.62", "method": "NONE", "url": "error:transaction-end-before-headers", "result": "NONE_NONE"},
            {"ts": now, "client": "172.30.10.10", "method": "CONNECT", "url": "ollama.com:443", "result": "TCP_DENIED"}]
    (d / "access.log").write_text("\n".join(json.dumps(r) for r in rows))
    out = squid.read_requests(tmp_path, 1)
    assert [(r["host"], r["denied"]) for r in out] == [("api.telegram.org", False), ("ollama.com", True)]
