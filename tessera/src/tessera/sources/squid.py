"""Squid egress proxy JSON access log: which container asked for which domain, and was it allowed."""
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


def _host(url: str) -> str:
    if "://" in url:
        return (urlsplit(url).hostname or "").lower()
    return url.rsplit(":", 1)[0].lower()          # CONNECT host:443


def read_requests(logs_dir: Path, hours: int) -> list[dict]:
    f = logs_dir / "squid" / "access.log"
    out: list[dict] = []
    try:
        lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return out
    cutoff = time.time() - hours * 3600
    for line in lines:
        try:
            r = json.loads(line)
            ts = datetime.fromisoformat(str(r["ts"]))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)   # the jari-stack Squid container logs in UTC
        except (ValueError, KeyError, TypeError):
            continue
        if ts.timestamp() < cutoff:
            continue
        url = str(r.get("url", ""))
        if url.startswith("error:") or not _host(url):
            continue  # Squid's pseudo-URLs for failed transactions, not a destination
        result = str(r.get("result", ""))
        out.append({
            "ts": ts.timestamp(), "client": str(r.get("client", "")), "host": _host(str(r.get("url", ""))),
            "method": str(r.get("method", "")), "status": str(r.get("status", "")),
            "denied": "DENIED" in result, "bytes": int(r.get("bytes") or 0), "source": "squid",
        })
    return out
