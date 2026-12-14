"""The agent register: one YAML file per agent in jari_mcp/agent_registry/.
An agent that isn't in the register cannot be run or delegated to."""
from functools import lru_cache
from pathlib import Path

import yaml

REGISTRY_DIR = Path(__file__).parent / "agent_registry"
REQUIRED = ("name", "role", "owner", "description", "data_class")
ROLES = ("manager", "specialist", "gateway", "worker")  # worker: a model with no tools at all
DATA_CLASSES = ("public", "internal", "confidential")


@lru_cache(maxsize=1)
def load_all() -> dict[str, dict]:
    agents = {}
    for f in sorted(REGISTRY_DIR.glob("*.yaml")):
        spec = yaml.safe_load(f.read_text())
        missing = [k for k in REQUIRED if k not in spec]
        if missing:
            raise ValueError(f"{f.name}: missing {missing}")
        if spec["role"] not in ROLES or spec["data_class"] not in DATA_CLASSES:
            raise ValueError(f"{f.name}: bad role or data_class")
        if spec["role"] == "specialist" and not spec.get("tools"):
            raise ValueError(f"{f.name}: a specialist needs an explicit tool allowlist")
        if spec["role"] == "worker" and (spec.get("tools") or spec.get("mcp_profile") or spec.get("delegates")):
            raise ValueError(f"{f.name}: a worker may not have tools, an MCP profile or delegates")
        agents[spec["name"]] = spec
    for a in agents.values():
        for d in a.get("delegates", []):
            if d not in agents or agents[d]["role"] != "specialist":
                raise ValueError(f"{a['name']}: delegate '{d}' is not a registered specialist")
    return agents


def get(name: str) -> dict:
    agents = load_all()
    if name not in agents:
        raise KeyError(f"Agent '{name}' is not in the register. Known: {', '.join(agents)}")
    return agents[name]


def public_view(s: dict) -> dict:
    keys = ("name", "role", "owner", "description", "model", "mcp_profile", "tools", "delegates",
            "data_class", "channels_denied", "max_steps", "channels", "triggers", "approval_required", "controls",
            "sources")
    return {k: s[k] for k in keys if k in s}
