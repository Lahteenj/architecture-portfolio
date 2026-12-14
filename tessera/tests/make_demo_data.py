"""Synthetic lab for demos and screenshots: no real addresses, logs or hosts.

    python tests/make_demo_data.py OUT_DIR
    TESSERA_LOGS_DIR=OUT/logs TESSERA_PANOS_DIR=OUT/panos TESSERA_TRACES_DIR=OUT/traces python tests/dev_server.py

Containers come from tests/fixtures (the jari-stack layout). Internet addresses are documentation ranges
(RFC 5737) except the two public DNS resolvers used as probe targets. LAN is 192.168.1.0/24.
"""
import json
import random
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).parent
EDGE_GW, OLLAMA, WEBUI, N8N, EGRESS, EGRESS_OUT, TG = ("172.30.20.128", "172.30.10.10", "172.30.10.20", "172.30.10.30",
                                                       "172.30.10.5", "172.30.30.5", "172.30.10.62")
EDGE_CORE, EDGE = "172.30.10.2", "172.30.20.2"
ROGUE = "172.30.10.131"          # a short-lived container nobody named: shows up as "unknown"


def conn(ts, src, dst, port, state="SF", service="http", b=(2000, 20000)):
    return {"ts": ts, "uid": f"C{random.randrange(1 << 40):x}", "id.orig_h": src, "id.orig_p": random.randint(32768, 60999),
            "id.resp_h": dst, "id.resp_p": port, "proto": "tcp", "service": service, "duration": round(random.random() * 3, 3),
            "orig_bytes": random.randint(*b) // 10, "resp_bytes": random.randint(*b), "conn_state": state}


def main(out: Path) -> None:
    random.seed(7)
    now = time.time()
    logs, panos, traces = out / "logs", out / "panos", out / "traces"
    for d in ("zeek/core", "zeek/edge", "zeek/egress", "squid"):
        (logs / d).mkdir(parents=True, exist_ok=True)
    panos.mkdir(parents=True, exist_ok=True)
    traces.mkdir(parents=True, exist_ok=True)

    core, edge, egress, squid = [], [], [], []
    for i in range(400):
        ts = now - random.random() * 20 * 3600
        core.append(conn(ts, WEBUI, OLLAMA, 11434, b=(5000, 400000)))
        if i % 2:
            core.append(conn(ts, N8N, OLLAMA, 11434, b=(3000, 90000)))
        if i % 3 == 0:
            core.append(conn(ts, TG, OLLAMA, 11434, b=(4000, 120000)))
            core.append(conn(ts, TG, EGRESS, 3128, service="http"))
        if i % 4 == 0:
            edge.append(conn(ts, EDGE_GW, EDGE, 3000))
            core.append(conn(ts, EDGE_CORE, WEBUI, 8080))
        if i % 9 == 0:
            core.append(conn(ts, N8N, EGRESS, 3128))
            egress.append(conn(ts, EGRESS_OUT, "203.0.113.80", 443, service="ssl"))
    for i in range(25):                                    # the unnamed container: policy violations
        ts = now - 5 * 3600 - random.random() * 3600
        core.append(conn(ts, ROGUE, OLLAMA, 11434))
        core.append(conn(ts, ROGUE, N8N, 5678))
    for i in range(6):                                     # something tried a port that is not open
        core.append(conn(now - random.random() * 7200, N8N, WEBUI, 22, state="REJ", service=""))
    for d, rows in (("core", core), ("edge", edge), ("egress", egress)):
        (logs / "zeek" / d / "conn.log").write_text("\n".join(json.dumps(r) for r in sorted(rows, key=lambda r: r["ts"])) + "\n")

    hosts = {"api.telegram.org": TG, "registry.ollama.ai": OLLAMA, "api.n8n.io": N8N}
    for i in range(160):
        host = random.choice(list(hosts))
        ts = datetime.fromtimestamp(now - random.random() * 20 * 3600, timezone.utc).isoformat()
        squid.append({"ts": ts, "client": hosts[host], "method": "CONNECT", "url": f"{host}:443", "status": 200,
                      "result": "TCP_TUNNEL/200", "bytes": random.randint(800, 90000)})
    for i in range(8):                                     # denied: not on the allowlist
        ts = datetime.fromtimestamp(now - random.random() * 8 * 3600, timezone.utc).isoformat()
        squid.append({"ts": ts, "client": N8N, "method": "CONNECT", "url": "telemetry.vendor.example:443", "status": 403,
                      "result": "TCP_DENIED/403", "bytes": 0})
    (logs / "squid" / "access.log").write_text("\n".join(json.dumps(r) for r in squid) + "\n")

    head = ("Receive Time,Type,Threat/Content Type,Source address,Destination address,Rule,Application,Source Zone,"
            "Destination Zone,Destination Port,IP Protocol,Action,Bytes,Threat/Content Name,Severity")
    rows, fmt = [head], lambda t: datetime.fromtimestamp(t).strftime("%Y/%m/%d %H:%M:%S")
    lan = [f"192.168.1.{n}" for n in (20, 21, 30, 41, 42, 55, 60, 77)]
    apps = [("ssl", 443), ("dns-base", 53), ("web-browsing", 80), ("google-base", 443), ("ntp-base", 123)]
    for i in range(3000):
        t, src, (app, port) = now - random.random() * 20 * 3600, random.choice(lan), random.choice(apps)
        dst = random.choice(["198.51.100.20", "203.0.113.80", "192.0.2.44", "8.8.8.8", "1.1.1.1"])
        rows.append(f"{fmt(t)},TRAFFIC,end,{src},{dst},allow-outbound,{app},trust,untrust,{port},tcp,allow,{random.randint(500, 900000)},,")
    for i in range(2500):                                  # internet noise: scanners, all blocked
        t = now - random.random() * 20 * 3600
        src = random.choice([f"203.0.113.{n}" for n in range(150, 170)] + [f"198.51.100.{n}" for n in range(200, 210)])
        port = random.choice([22, 23, 445, 3389, 5900, 8080] + list(range(1000, 1012)))
        rows.append(f"{fmt(t)},TRAFFIC,deny,{src},192.168.1.1,interzone-default,incomplete,untrust,trust,{port},tcp,deny,0,,")
    for i in range(3):                                     # one published service: flagged because it is inbound
        rows.append(f"{fmt(now - i * 900)},TRAFFIC,end,198.51.100.77,192.168.1.60,nas-remote,ssl,untrust,dmz,8443,tcp,allow,40000,,")
    (panos / "traffic.csv").write_text("\n".join(rows) + "\n")
    shutil.copy(HERE / "fixtures" / "panos-config.xml", panos / "config.xml")

    sys.path.insert(0, str(HERE))
    import make_paths_fixture
    latest = make_paths_fixture.build()
    write_path_history(traces, latest, now)
    (traces / "latest.json").write_text(json.dumps(latest))
    print(f"demo lab written to {out}")


def write_path_history(traces: Path, latest: dict, now: float) -> None:
    """24 h of minute checks, per-hop stats and 30-minute traces, with two staged incidents:
    GitHub: from 12 minutes ago latency rises at the transit hop and stays raised to the destination (blame it).
    Google: one router answers slowly, but the hops after it are normal (do not blame it)."""
    day = time.strftime("%Y%m%d", time.localtime(now))
    hist, hops, routes = [], [], []
    for m in range(24 * 60, -1, -1):
        ts = now - m * 60
        row, minute_hops = [], []
        for t in latest["targets"]:
            path = t["path"]["hops"]
            out, cum = [], 0.0
            for h in path:
                base = h["addrs"][0]["rtt_ms"] if h["addrs"] else None
                if base is None:
                    out.append([h["ttl"], None, None, 100]); continue
                extra = 0.0
                if t["name"] == "GitHub" and m < 12 and h["ttl"] >= 5:
                    extra = 38.0                                   # real problem, carried downstream
                if t["name"] == "Google DNS" and h["ttl"] == 4 and m < 15:
                    extra = 45.0                                   # slow router, not a path problem
                rtt = base + extra + random.random() * 1.5
                out.append([h["ttl"], h["addrs"][0]["ip"], round(rtt, 2), 0])
            if not t["up"] and m < 5:
                out = out[:5] + [[x[0], None, None, 100] for x in out[5:]]
            minute_hops.append({"ts": round(ts), "name": t["name"], "h": out})
            dest = out[-1][2] if out and out[-1][2] is not None else round(t["rtt_ms"] or 38.0 + random.random(), 2)
            t["hops_now"] = out
            row.append([t["name"], dest if (t["up"] or m >= 5) else None, 0 if (t["up"] or m >= 5) else 100])
        hist.append({"ts": round(ts), "r": row})
        hops += minute_hops
        if m % 30 == 0:
            for t in latest["targets"]:
                p = t["prev_path"] if (t.get("prev_path") and m > 37) else t["path"]
                routes.append({"ts": round(ts), "name": t["name"], "hops": p["hops"], "links": p.get("links", []),
                               "flows": 6, "port": 443})
    for name, rows in (("history", hist), ("hops", hops), ("routes", routes)):
        (traces / f"{name}-{day}.jsonl").write_text("\n".join(json.dumps(r, separators=(",", ":")) for r in rows) + "\n")


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "demo"))
