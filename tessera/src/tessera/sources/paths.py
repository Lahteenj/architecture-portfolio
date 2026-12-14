"""Path probe results (probe/tessera_probe.py running in WSL) from <traces>/latest.json."""
import json
import time
from pathlib import Path

STALE_SECONDS = 5 * 60


def read_paths(d: Path) -> dict | None:
    f = d / "latest.json"
    try:
        data = json.loads(f.read_text())
    except (OSError, ValueError):
        return None
    age = time.time() - float(data.get("ts", 0))
    data["age"] = round(age)
    data["stale"] = age > STALE_SECONDS
    for t in data.get("targets", [])[:20]:
        t["redundant_hops"] = sum(1 for h in (t.get("path") or {}).get("hops", []) if len(h.get("addrs", [])) > 1)
        prev = {a["ip"] for h in (t.get("prev_path") or {}).get("hops", []) for a in h["addrs"]}
        now = {a["ip"] for h in (t.get("path") or {}).get("hops", []) for a in h["addrs"]}
        t["gone"] = sorted(prev - now)[:20]          # routers on the previous path that are not on this one
    return data


def path_events(paths: dict | None) -> list[dict]:
    if not paths:
        return []
    ev = []
    if paths["stale"]:
        ev.append({"ts": paths["ts"], "severity": "medium", "source": "paths", "node": None,
                   "title": f"Path probe not reporting ({paths['age'] // 60} min)",
                   "detail": "The probe in WSL stopped writing traces/latest.json: check the scheduled task 'Tessera path probe'."})
    for t in paths.get("targets", []):
        if not t.get("up"):
            ev.append({"ts": t.get("down_since") or t["checked"], "severity": "high", "source": "paths", "node": None,
                       "title": f"{t['name']} unreachable ({t['host']})",
                       "detail": f"{t.get('fails', 0)} failed checks in a row; " + _where(t)})
        if t.get("path_changed_at") and time.time() - t["path_changed_at"] < 24 * 3600:
            ev.append({"ts": t["path_changed_at"], "severity": "low", "source": "paths", "node": None,
                       "title": f"Route to {t['name']} changed",
                       "detail": ("routers no longer on the path: " + ", ".join(t["gone"][:5])) if t.get("gone") else "new routers on the path"})
    return ev


def _where(t: dict) -> str:
    hops = (t.get("path") or {}).get("hops", [])
    answering = [h for h in hops if h["addrs"]]
    if not answering:
        return "no router answered at all (local network or WSL problem)"
    last = answering[-1]
    return f"the trace stops after hop {last['ttl']} ({', '.join(a['ip'] for a in last['addrs'])})"
