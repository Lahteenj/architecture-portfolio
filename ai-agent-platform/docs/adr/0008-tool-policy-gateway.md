# ADR-0008: Tool policy enforced in a gateway outside the agent runtime

**Status:** accepted · 2026-12-13 · closes gap #1 of the reference-architecture comparison

## Context
Until v0.6 the agent runtime (`agent.py`) ran the model loop, started the tool processes, held the data
mounts and checked the tool allowlist, all in one process and one container. A runtime subverted through
its model (prompt injection in tool output or a message) would sit next to the tools, the data and the
rules that are meant to contain it. AWS AgentCore (Gateway + Cedar policies), Docker MCP Gateway
(interceptors) and Microsoft's agent registry all put the policy decision outside the agent for this reason.

## Decision
* **`tool-gateway`** (jari-mcp image, `jari-tool-gateway`, ai-core .45, no published port) is the only place
  agent tools run. Agent runtimes (telegram-bridge, agent.cmd, eval.cmd) have no `/data` or `/logs` mounts,
  start no tools, and with `JARI_REQUIRE_TOOL_GATEWAY=1` refuse to run tools any other way (fail closed).
* **Identity per runtime**: a random token per runtime (telegram, local, eval) in the SecretStore vault;
  the policy holds only its SHA-256. The gateway holds no secrets.
* **Policy as code** in `jari-stack/policy/tool-policy.yaml`: owned by the platform repo, not by the agent
  repo. Agent YAMLs *request* tools; the policy *grants* them (separation of duties). Default deny.
  Evaluation order: runtime -> kill switch -> runtime may run agent -> tool grant -> approval required ->
  argument constraints (path prefix, numeric range, length, enum) -> rate limit. First failure decides and
  is named in the response and the log.
* **Decision log** `mcp-audit/gateway-*.jsonl` (every allow and deny, policy version, args, latency), kept
  apart from the agents' own audit trail so the two can be reconciled.
* **A fresh tool process per call**, restricted to the agent's profile (`JARI_MCP_PROFILE`): no state leaks
  between calls or agents, and a policy mistake still cannot reach another domain's tools.
* Invalid policy changes are rejected; the last good policy stays active and `/healthz` reports the error.
* The eval gate runs through the gateway with its own runtime token, so evals test the real path.

## Examples of what the policy now enforces outside the model's reach
* Telegram may run security, platform, research, assurance, never finance (was a runtime check before).
* Research's `ask_local_model` only accepts aligned models: the abliterated model can never be reached through a tool.
* Security's file tools only accept paths under `/data`, with `..` rejected before the tool runs.
* `embed_text` exists in the research profile but is not granted, so it is never even offered to the model.

## Consequences
* +0.5 s per tool call for the fresh process; accepted for isolation.
* Claude Desktop's own jari-mcp server is not behind the gateway: that is the operator's session, with a
  human choosing each call. Recorded as an accepted exception.
* The runtime still knows which agent it runs; the gateway trusts that claim within what the runtime's token
  allows. Per-agent identities (Entra Agent ID / workload identity) remain gap #2.
* The gateway speaks a narrow JSON API to runtimes and MCP to the tools. An MCP-native front door
  (Streamable HTTP + OAuth 2.1) is roadmap phase 5. Cedar was considered for the policy language; YAML with
  a 150-line evaluator keeps every rule readable and testable today and can be compiled to Cedar later.
* Next: the assurance agent reconciles `agents-*.jsonl` against `gateway-*.jsonl` (a tool result the gateway
  never allowed is a finding), and approval-required tools get a Telegram reply-to-approve channel.
