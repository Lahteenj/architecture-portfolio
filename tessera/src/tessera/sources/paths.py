"""Path probe results (probe/tessera_probe.py running in WSL) from <traces>/latest.json."""
import json
import time
from pathlib import Path

STALE_SECONDS = 5 * 60


BASELINE_HOURS = 24
MIN_BASELINE = 30               # minute samples before a hop has a "usual" to compare with
SMOOTH = 3                      # current = the last 3 minutes, so one slow probe is not a fault
_cache: dict = {}


def _jsonl(files: list[Path], since: float) -> list[dict]:
    """Read probe JSONL files (cached by name, mtime and size), records newer than since."""
    out = []
    for f in files:
        try:
            st = f.stat()
        except OSError:
            continue
        key = (str(f), st.st_mtime, st.st_size)
        if key not in _cache:
            for k in [k for k in _cache if k[0] == str(f)]:
                _cache.pop(k)
            recs = []
            for line in f.read_text(errors="replace").splitlines():
                try:
                    recs.append(json.loads(line))
                except ValueError:
                    continue
            _cache[key] = recs
        out += [r for r in _cache[key] if float(r.get("ts", 0)) >= since]
    return out


def _days(d: Path, prefix: str, hours: float) -> list[Path]:
    days = {time.strftime("%Y%m%d", time.localtime(time.time() - h * 3600)) for h in range(0, int(hours) + 25, 12)}
    return sorted(f for f in d.glob(f"{prefix}-*.jsonl") if f.stem.split("-")[-1] in days)


def _median(v: list[float]) -> float | None:
    v = sorted(x for x in v if x is not None)
    return v[len(v) // 2] if v else None


def _route_changed(old: dict | None, new: dict | None) -> bool:
    a = {h["ttl"]: {x["ip"] for x in h["addrs"]} for h in (old or {}).get("hops", []) if h["addrs"]}
    b = {h["ttl"]: {x["ip"] for x in h["addrs"]} for h in (new or {}).get("hops", []) if h["addrs"]}
    return any(a[t].isdisjoint(b[t]) for t in a.keys() & b.keys())


def locate_fault(samples: list[list[list]], now_n: int = SMOOTH) -> dict:
    """Where does a problem start? samples: per minute, [[ttl, router, avg_ms, loss_pct], ...], oldest first.

    Each hop is compared with its own usual (median over the baseline). A hop is blamed only if its excess
    latency or loss carries on to every later hop that answers, including the destination: routers answer
    probes at low priority, so a spike that does not persist downstream is the router, not the path."""
    if len(samples) < MIN_BASELINE + now_n:
        return {"state": "learning", "samples": len(samples)}
    base, cur = samples[:-now_n], samples[-now_n:]
    ttls = sorted({h[0] for s in samples for h in s})
    stat = {}
    for t in ttls:
        b_rtt = _median([h[2] for s in base for h in s if h[0] == t])
        b_loss = _median([h[3] for s in base for h in s if h[0] == t]) or 0
        c = [h for s in cur for h in s if h[0] == t]
        c_rtt = sum(h[2] for h in c if h[2] is not None) / max(1, sum(1 for h in c if h[2] is not None)) if any(h[2] is not None for h in c) else None
        c_loss = sum(h[3] for h in c) / len(c) if c else 100
        router = next((h[1] for h in reversed(c) if h[1]), None)
        if b_rtt is None:                              # never answers: silent router, nothing to judge
            continue
        stat[t] = {"ttl": t, "router": router, "rtt": c_rtt, "base_rtt": b_rtt, "loss": c_loss, "base_loss": b_loss,
                   "x_rtt": (c_rtt - b_rtt) if c_rtt is not None else None, "x_loss": c_loss - b_loss}
    order = [stat[t] for t in sorted(stat)]
    for i, h in enumerate(order):
        later = order[i + 1:]
        if not later:
            break
        if h["x_rtt"] is not None and h["x_rtt"] >= max(10, 0.5 * h["base_rtt"]) and all(
                l["x_rtt"] is not None and l["x_rtt"] >= 0.6 * h["x_rtt"] for l in later):
            return {"state": "fault", "kind": "latency", "ttl": h["ttl"], "router": h["router"],
                    "excess_ms": round(h["x_rtt"], 1), "usual_ms": round(h["base_rtt"], 1), "hops": order}
        if h["x_loss"] >= 20 and all(l["x_loss"] >= 0.6 * h["x_loss"] for l in later):
            return {"state": "fault", "kind": "loss", "ttl": h["ttl"], "router": h["router"],
                    "loss_pct": round(h["loss"]), "usual_loss": round(h["base_loss"]), "hops": order}
    return {"state": "ok", "hops": order}


def read_paths(d: Path) -> dict | None:
    f = d / "latest.json"
    try:
        data = json.loads(f.read_text())
    except (OSError, ValueError):
        return None
    age = time.time() - float(data.get("ts", 0))
    data["age"] = round(age)
    data["stale"] = age > STALE_SECONDS
    since = time.time() - BASELINE_HOURS * 3600
    minutes = _jsonl(_days(d, "history", BASELINE_HOURS), since)
    hop_recs = _jsonl(_days(d, "hops", BASELINE_HOURS), since)
    route_recs = _jsonl(_days(d, "routes", BASELINE_HOURS), since)
    for t in data.get("targets", [])[:20]:
        t["redundant_hops"] = sum(1 for h in (t.get("path") or {}).get("hops", []) if len(h.get("addrs", [])) > 1)
        if not _route_changed(t.get("prev_path"), t.get("path")):
            t["path_changed_at"], t["gone"] = None, []   # silence or a different subset of the same routers
        else:
            now_at = {h["ttl"]: {a["ip"] for a in h["addrs"]} for h in t["path"]["hops"] if h["addrs"]}
            t["gone"] = sorted({a["ip"] for h in t["prev_path"]["hops"] for a in h["addrs"]
                                if h["ttl"] in now_at and a["ip"] not in now_at[h["ttl"]]})[:20]
        buckets: dict[int, list] = {}
        for r in minutes:                             # 24 h at 5-minute resolution for the timeline
            for name, rtt, loss in r.get("r", []):
                if name == t["name"]:
                    buckets.setdefault(int(r["ts"]) // 300 * 300, []).append((rtt, loss))
        t["series"] = [[k, round(sum(x[0] for x in v if x[0] is not None) / max(1, sum(1 for x in v if x[0] is not None)), 2)
                        if any(x[0] is not None for x in v) else None, max(x[1] for x in v)] for k, v in sorted(buckets.items())]
        changes, prev = [], None                      # every real route change in the window, for the timeline
        for r in sorted((r for r in route_recs if r.get("name") == t["name"]), key=lambda r: r["ts"]):
            if prev is not None and _route_changed(prev, r):
                changes.append(int(r["ts"]))
            prev = r
        t["route_changes"] = changes[-50:]
        mine = [r["h"] for r in hop_recs if r.get("name") == t["name"]]
        t["fault"] = locate_fault(mine)
    return data


def read_history(d: Path, name: str, hours: float = 24) -> dict:
    """For the timeline hover: every full trace and the per-hop stats (5-minute buckets) of one target."""
    hours = max(1.0, min(float(hours), 168.0))
    since = time.time() - hours * 3600
    routes = [r for r in _jsonl(_days(d, "routes", hours), since) if r.get("name") == name][-400:]
    buckets: dict[int, dict] = {}
    for r in _jsonl(_days(d, "hops", hours), since):
        if r.get("name") != name:
            continue
        b = buckets.setdefault(int(r["ts"]) // 300 * 300, {})
        for ttl, router, rtt, loss in r["h"]:
            b.setdefault(ttl, []).append((router, rtt, loss))
    hops = []
    for ts, b in sorted(buckets.items()):
        row = []
        for ttl, v in sorted(b.items()):
            rt = [x[1] for x in v if x[1] is not None]
            routers = [x[0] for x in v if x[0]]
            row.append([ttl, max(set(routers), key=routers.count) if routers else None,
                        round(sum(rt) / len(rt), 2) if rt else None, round(sum(x[2] for x in v) / len(v))])
        hops.append([ts, row])
    return {"name": name, "routes": routes, "hops": hops}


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
        fault = t.get("fault") or {}
        if t.get("up") and fault.get("state") == "fault":
            where = f"hop {fault['ttl']} ({fault.get('router') or 'no reply'})"
            what = (f"+{fault['excess_ms']} ms over its usual {fault['usual_ms']} ms" if fault["kind"] == "latency"
                    else f"{fault['loss_pct']}% loss (usually {fault['usual_loss']}%)")
            ev.append({"ts": t["checked"], "severity": "medium", "source": "paths", "node": None,
                       "title": f"{t['name']}: path degraded from {where}",
                       "detail": f"{what}, and it carries on to the destination: the problem starts there."})
        changes = t.get("route_changes") or ([int(t["path_changed_at"])] if t.get("path_changed_at") else [])
        for i, ts in enumerate(changes):                  # a note, not an alarm: routes move all the time
            latest = i == len(changes) - 1
            ev.append({"ts": ts, "severity": "info", "source": "paths", "node": None,
                       "title": f"Route to {t['name']} changed",
                       "detail": (("routers no longer on the path: " + ", ".join(t["gone"][:5])) if latest and t.get("gone")
                                  else "the provider moved the traffic to other routers; hover the timeline to compare")})
    return ev


def _where(t: dict) -> str:
    hops = (t.get("path") or {}).get("hops", [])
    answering = [h for h in hops if h["addrs"]]
    if not answering:
        return "no router answered at all (local network or WSL problem)"
    last = answering[-1]
    return f"the trace stops after hop {last['ttl']} ({', '.join(a['ip'] for a in last['addrs'])})"
