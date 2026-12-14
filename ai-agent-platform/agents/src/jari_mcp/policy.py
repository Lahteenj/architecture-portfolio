"""Tool policy: who may call which tool, with which arguments, how often. Pure and deterministic.

The policy file lives in jari-stack (policy/tool-policy.yaml), not in this repo: agent definitions here
*request* tools, the platform owner *grants* them there (separation of duties). The tool gateway is the
only component that evaluates it. Default deny: anything not granted is refused.

Evaluation order (first failing step decides, and the reason names it):
  1 runtime   the caller's token (stored as SHA-256 only) identifies a runtime: telegram, local, eval
  2 kill      kill switch engaged -> everything denied
  3 agent     the runtime may run this agent (telegram may never run finance)
  4 grant     the agent has a grant for this tool
  5 approval  tools listed under approval_required are refused until an approval channel exists
  6 args      argument constraints: prefix (paths), max / min (numbers), max_len (text), enum
  7 rate      calls per minute per (runtime, agent, tool)
"""
from __future__ import annotations

import hashlib
import hmac
import posixpath
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEFAULT_RATE_PER_MIN = 30
DEFAULT_MAX_OUTPUT = 20000


@dataclass
class Decision:
    allow: bool
    reason: str
    runtime: str = ""
    agent: str = ""
    tool: str = ""
    step: str = ""                      # which evaluation step decided (see module docstring)

    def as_dict(self) -> dict:
        return {"decision": "allow" if self.allow else "deny", "reason": self.reason, "step": self.step,
                "runtime": self.runtime, "agent": self.agent, "tool": self.tool}


class PolicyError(ValueError):
    pass


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class Policy:
    raw: dict
    version: str
    _calls: dict = field(default_factory=lambda: defaultdict(deque))

    # ---------- loading ----------
    @classmethod
    def from_text(cls, text: str) -> "Policy":
        raw = yaml.safe_load(text) or {}
        cls._validate(raw)
        return cls(raw=raw, version=hashlib.sha256(text.encode()).hexdigest()[:12])

    @classmethod
    def load(cls, path: Path) -> "Policy":
        return cls.from_text(path.read_text(encoding="utf-8"))

    @staticmethod
    def _validate(raw: dict) -> None:
        if raw.get("default", "deny") != "deny":
            raise PolicyError("default must be 'deny'")
        runtimes, agents = raw.get("runtimes") or {}, raw.get("agents") or {}
        for name, rt in runtimes.items():
            h = str(rt.get("token_sha256", ""))
            if h and (len(h) != 64 or any(c not in "0123456789abcdef" for c in h)):
                raise PolicyError(f"runtime {name}: token_sha256 must be 64 hex characters")
            allowed = rt.get("agents", [])
            if allowed != "*" and not isinstance(allowed, list):
                raise PolicyError(f"runtime {name}: agents must be a list or '*'")
            for a in allowed if isinstance(allowed, list) else []:
                if a not in agents:
                    raise PolicyError(f"runtime {name}: unknown agent '{a}'")
        for name, ag in agents.items():
            if not ag.get("profile"):
                raise PolicyError(f"agent {name}: profile is required")
            for tool, rule in (ag.get("tools") or {}).items():
                for arg, c in ((rule or {}).get("args") or {}).items():
                    bad = set(c) - {"prefix", "max", "min", "max_len", "enum"}
                    if bad:
                        raise PolicyError(f"agent {name}, tool {tool}, arg {arg}: unknown constraint {sorted(bad)}")

    # ---------- queries ----------
    def runtime_for(self, token: str | None) -> str | None:
        if not token:
            return None
        h = token_hash(token)
        for name, rt in (self.raw.get("runtimes") or {}).items():
            if rt.get("token_sha256") and hmac.compare_digest(h, rt["token_sha256"]):
                return name
        return None

    def runtime(self, name: str) -> dict:
        return (self.raw.get("runtimes") or {}).get(name, {})

    def agent(self, name: str) -> dict | None:
        return (self.raw.get("agents") or {}).get(name)

    def granted_tools(self, agent: str) -> list[str]:
        return sorted(((self.agent(agent) or {}).get("tools") or {}).keys())

    def max_output(self) -> int:
        return int((self.raw.get("limits") or {}).get("max_output_chars", DEFAULT_MAX_OUTPUT))

    def may_run(self, runtime: str, agent: str) -> bool:
        allowed = self.runtime(runtime).get("agents", [])
        return agent in (self.raw.get("agents") or {}) and (allowed == "*" or agent in allowed)

    # ---------- the decision ----------
    def decide(self, runtime: str | None, agent: str, tool: str, args: dict | None,
               killed: bool = False, now: float | None = None) -> Decision:
        d = lambda ok, why, step: Decision(ok, why, runtime or "", agent, tool, step)  # noqa: E731
        if not runtime:
            return d(False, "unknown or missing runtime token", "runtime")
        if killed:
            return d(False, "kill switch engaged", "kill")
        if not self.may_run(runtime, agent):
            return d(False, f"runtime '{runtime}' may not run agent '{agent}'", "agent")
        rule = ((self.agent(agent) or {}).get("tools") or {}).get(tool)
        if rule is None and tool not in ((self.agent(agent) or {}).get("tools") or {}):
            return d(False, f"agent '{agent}' has no grant for tool '{tool}' (default deny)", "grant")
        rule = rule or {}
        if tool in (self.raw.get("approval_required") or []):
            return d(False, f"tool '{tool}' needs human approval and no approval channel is configured", "approval")
        problem = check_args(args or {}, rule.get("args") or {})
        if problem:
            return d(False, problem, "args")
        limit = int(rule.get("rate_per_min", DEFAULT_RATE_PER_MIN))
        q, now = self._calls[(runtime, agent, tool)], now or time.time()
        while q and q[0] < now - 60:
            q.popleft()
        if len(q) >= limit:
            return d(False, f"rate limit: {limit} calls per minute for {agent}/{tool}", "rate")
        q.append(now)
        return d(True, "granted", "grant")


def check_args(args: dict, constraints: dict) -> str | None:
    for name, c in constraints.items():
        if name not in args:
            continue                         # the tool's own default applies; defaults are safe by design
        v = args[name]
        if "prefix" in c:
            if not isinstance(v, str):
                return f"argument '{name}' must be a path string"
            norm = posixpath.normpath(v.replace("\\", "/"))
            prefixes = c["prefix"] if isinstance(c["prefix"], list) else [c["prefix"]]
            if ".." in v.replace("\\", "/").split("/") or not any(
                    norm == p.rstrip("/") or norm.startswith(p.rstrip("/") + "/") for p in prefixes):
                return f"argument '{name}' must be under {', '.join(prefixes)}"
        if "max" in c or "min" in c:
            try:
                num = float(v)
            except (TypeError, ValueError):
                return f"argument '{name}' must be a number"
            if "max" in c and num > c["max"]:
                return f"argument '{name}' exceeds the maximum {c['max']}"
            if "min" in c and num < c["min"]:
                return f"argument '{name}' is below the minimum {c['min']}"
        if "max_len" in c and len(str(v)) > int(c["max_len"]):
            return f"argument '{name}' is longer than {c['max_len']} characters"
        if "enum" in c and v not in c["enum"]:
            return f"argument '{name}' must be one of {c['enum']}"
    return None
