"""Assurance: review what the agents did, from their JSONL audit trail.
Read-only and independent: the assurance agent is never given tools that act."""
import json
import time
from collections import Counter, defaultdict

from jari_mcp.config import AUDIT_DIR


def iter_audit(hours: float):
    cutoff = time.time() - hours * 3600
    if not AUDIT_DIR.is_dir():
        return
    for f in sorted(AUDIT_DIR.glob("agents-*.jsonl")):
        if f.stat().st_mtime < cutoff:
            continue
        for line in f.open(errors="ignore"):
            try:
                e = json.loads(line)
                ts = time.mktime(time.strptime(e["ts"], "%Y-%m-%dT%H:%M:%S"))
            except (ValueError, KeyError):
                continue
            if ts >= cutoff:
                yield e


def review(hours: float = 24) -> dict:
    per = defaultdict(lambda: Counter())
    tools = defaultdict(Counter)
    findings = []
    for e in iter_audit(hours):
        agent, ev = str(e.get("agent", "?"))[:40], str(e.get("event", "?"))[:30]
        per[agent][ev] += 1
        if ev == "tool_call":
            tools[agent][str(e.get("tool", "?"))[:40]] += 1
        if ev in ("denied", "stopped", "killed", "redacted", "sender_denied", "rate_limited", "error"):
            findings.append({k: str(e.get(k, ""))[:120] for k in ("ts", "agent", "event", "tool", "reason", "cid")})
    return {
        "window_hours": hours,
        "agents": {a: {"events": dict(c), "tools_used": dict(tools[a])} for a, c in per.items()},
        "findings": findings[-50:],
        "verdict_hint": "Investigate: denied tool calls, max-step stops, kill-switch hits, unknown senders.",
    }


def register(mcp):
    @mcp.tool()
    def audit_review(hours: float = 24) -> str:
        """Review the agents' audit trail: runs, tool calls per agent, and findings
        (denied tools, step-limit stops, kill-switch hits, redactions, unknown Signal senders)."""
        return json.dumps(review(hours), indent=1)
