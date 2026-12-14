import json
import time
from pathlib import Path

from tessera import intel as ti, model, routes
from tessera.sources import panos_config, trivy

FIX = Path(__file__).parent / "fixtures"


def test_feed_parsers():
    assert ti.parse_urlhaus("# x\n127.0.0.1\tevil.example\n127.0.0.1\tbad..x\n") == {"evil.example"}
    d, i = ti.parse_threatfox(json.dumps({"1": [{"ioc_value": "c2.example", "ioc_type": "domain"},
                                                {"ioc_value": "203.0.113.9:443", "ioc_type": "ip:port"}]}))
    assert d == {"c2.example"} and i == {"203.0.113.9"}
    assert ti.parse_ip_lines("# c\n198.51.100.7\nnot-an-ip\n") == {"198.51.100.7"}
    assert ti.parse_drop('{"cidr":"192.0.2.0/24","sblid":"SBL1"}\n; comment\n198.18.0.0/15 ; SBL2\n') == {"192.0.2.0/24", "198.18.0.0/15"}
    kev = ti.parse_kev(json.dumps({"vulnerabilities": [{"cveID": "CVE-2021-44228", "vulnerabilityName": "Log4Shell",
                                                        "knownRansomwareCampaignUse": "Known"}]}))
    assert kev["CVE-2021-44228"]["ransomware"] is True


def test_intel_matching():
    it = ti.Intel({"domains": {"evil.example": "urlhaus"}, "ips": {"203.0.113.9": "feodo"},
                   "cidrs": {"198.18.0.0/15": "spamhaus_drop"}})
    assert it.domain("cdn.evil.example") == "urlhaus" and it.domain("notevil.example") is None
    assert it.ip("203.0.113.9") == "feodo" and it.ip("198.19.1.1").startswith("spamhaus_drop")
    assert it.ip("10.0.0.1") is None


def test_updater_keeps_good_data_when_all_feeds_fail(tmp_path, monkeypatch):
    (tmp_path / "intel.json").write_text('{"domains": {"keep.example": "urlhaus"}}')
    monkeypatch.setattr(ti, "FEEDS", {"urlhaus": "http://127.0.0.1:9/none"})
    status = ti.update(tmp_path)
    assert not status["urlhaus"]["ok"]
    assert "keep.example" in (tmp_path / "intel.json").read_text()


def test_malicious_domain_and_ip_become_critical(inv, rules, policy):
    it = ti.Intel({"domains": {"evil.example": "urlhaus"}, "ips": {"203.0.113.9": "feodo"}})
    sq = [{"ts": time.time(), "client": "172.30.10.62", "host": "x.evil.example", "method": "CONNECT", "status": "200",
           "denied": False, "bytes": 1, "source": "squid"}]
    zk = [{"ts": time.time(), "src": "172.30.30.5", "dst": "203.0.113.9", "dport": 443, "proto": "tcp", "service": "ssl",
           "state": "SF", "failed": False, "bytes": 9, "sensor": "egress", "source": "zeek"}]
    snap = model.build(inv, zk, sq, [], rules, policy, 24, intel=it)
    crit = [e for e in snap["events"] if e["source"] == "intel"]
    assert len(crit) == 2 and all(e["severity"] == "critical" for e in crit)
    assert any("ALLOWED" in e["detail"] for e in crit)
    tb = next(n for n in snap["nodes"] if n["id"] == "telegram-bridge")
    assert "malicious-contact" in tb["tag_names"] and snap["stats"]["intel_hits"] == 2


def test_trivy_and_exposure_ranking(inv, rules, policy, tmp_path):
    rep = {"ArtifactName": "ollama/ollama:latest", "Results": [{"Target": "x", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2021-44228", "PkgName": "log4j", "InstalledVersion": "2.14", "FixedVersion": "2.17", "Severity": "CRITICAL"},
        {"VulnerabilityID": "CVE-2000-1", "PkgName": "zlib", "InstalledVersion": "1", "Severity": "HIGH"}]}]}
    (tmp_path / "ollama.json").write_text(json.dumps(rep))
    reports = trivy.read_reports(tmp_path)
    it = ti.Intel({"kev": {"CVE-2021-44228": {"name": "Log4Shell"}}})
    zk = [{"ts": time.time(), "src": "172.30.20.2", "dst": "172.30.10.10", "dport": 11434, "proto": "tcp", "service": "http",
           "state": "SF", "failed": False, "bytes": 9, "sensor": "core", "source": "zeek"}]
    snap = model.build(inv, zk, [], [], rules, policy, 24, intel=it, vulns=reports)
    ol = next(n for n in snap["nodes"] if n["id"] == "ollama")
    assert ol["vulns"]["counts"]["CRITICAL"] == 1 and ol["vulns"]["kev"][0]["id"] == "CVE-2021-44228"
    assert "reachable from the edge" in ol["vulns"]["exposure"]
    assert any(e["source"] == "vuln" and e["severity"] == "critical" for e in snap["events"])


def test_container_routes(inv):
    nets = {n["name"]: n for n in inv.networks}
    core = next(c for c in inv.containers if c["name"] == "ollama")
    r = routes.container_routes(core, nets)
    assert not r["default_route"] and r["routes"][0]["dest"] == "172.30.10.0/24"
    eg = next(c for c in inv.containers if c["name"] == "egress-proxy")
    r = routes.container_routes(eg, nets)
    assert r["default_route"] and r["default_via"] == "ai-egress" and r["routes"][0]["dest"] == "0.0.0.0/0"


def test_panos_config_findings_and_no_secrets():
    c = panos_config.parse_config((FIX / "panos-config.xml").read_text())
    sev = {(f["rule"], f["severity"]) for f in c["findings"]}
    assert ("temp-any", "critical") in sev and ("rdp-in", "high") in sev
    assert any("shadowed" in f["text"] and f["rule"] == "trust-out-web" for f in c["findings"])
    assert [r["dest"] for r in c["routes"]] == ["0.0.0.0/0", "192.168.20.0/24"]
    assert "secret" not in json.dumps(c)
