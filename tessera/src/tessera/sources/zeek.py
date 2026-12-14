"""Zeek conn.log (JSON) from one sensor per Docker bridge: logs/zeek/<bridge>/conn*.log."""
import json
import time
from pathlib import Path

NOISE_PREFIXES = ("fe80:", "ff02:")          # IPv6 link-local / multicast chatter
FAILED_STATES = {"S0", "REJ", "RSTO", "RSTOS0", "RSTR", "RSTRH", "SH", "SHR", "OTH"}


def read_conns(logs_dir: Path, hours: int) -> list[dict]:
    cutoff = time.time() - hours * 3600
    out: list[dict] = []
    root = logs_dir / "zeek"
    if not root.is_dir():
        return out
    for sensor in sorted(p for p in root.iterdir() if p.is_dir()):
        for f in sorted(sensor.glob("conn*.log")):
            try:
                if f.stat().st_mtime < cutoff:
                    continue
                lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for line in lines:
                if not line.startswith("{"):
                    continue
                try:
                    r = json.loads(line)
                    ts = float(r["ts"])
                    src, dst = str(r["id.orig_h"]), str(r["id.resp_h"])
                except (ValueError, KeyError, TypeError):
                    continue
                if ts < cutoff or src.startswith(NOISE_PREFIXES) or dst.startswith(NOISE_PREFIXES):
                    continue
                state = str(r.get("conn_state", ""))
                out.append({
                    "ts": ts, "src": src, "dst": dst, "dport": int(r.get("id.resp_p") or 0),
                    "proto": str(r.get("proto", "")), "service": str(r.get("service") or ""),
                    "state": state, "failed": state in FAILED_STATES,
                    "bytes": int(r.get("orig_bytes") or 0) + int(r.get("resp_bytes") or 0),
                    "sensor": sensor.name, "source": "zeek",
                })
    return out
