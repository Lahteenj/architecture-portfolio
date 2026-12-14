# ADR-0003: An agent register as code, validated at load time

**Status:** Accepted

## Context
With several agents, the questions an auditor asks are: which agents exist, who owns each, what can it touch, what data does it handle, and where may it answer. If the answers live in prompts, they are neither enforceable nor reviewable.

## Decision
One YAML file per agent in `agent_registry/`. Required: `name`, `role` (manager | specialist | gateway), `owner`, `description`, `data_class` (public | internal | confidential). Specialists must declare an explicit `tools` allowlist and an `mcp_profile`. Optional policy fields: `channels_denied`, `max_steps`, `approval_required`, `triggers`.

The loader rejects incomplete or inconsistent entries (unknown role, delegate that is not a registered specialist, specialist without tools). Unregistered agents cannot run or be delegated to.

## Consequences
- The register is the inventory: `jari-agent --list` prints it, and the platform agent can report it.
- Policy is enforced by code, not by asking the model nicely: a specialist's MCP process only registers its profile's tools, and denied channels are checked before the model is called.
- Every change to an agent's authority is a reviewable diff.
