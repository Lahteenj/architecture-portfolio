# Governed local AI agents

A multi-agent platform that runs entirely on one workstation GPU, built to show **how agentic AI is governed**, not how big it is.
Every control that matters in an enterprise rollout (zoning, egress control, identity of agents, least-privilege tools, audit, kill switch, evaluation before release) is implemented and testable at home-lab scale.

> Scale is a budget question. Governance is a design question. This project is about the second one.

## At a glance

| | |
|---|---|
| Models | Local only (Ollama, `gpt-oss:20b` for agents). No prompt or tool result leaves the machine. |
| Protocol | Model Context Protocol (MCP, Python SDK 2.x); tools run only behind a **tool-policy gateway** |
| Agents | 1 manager, 5 specialists, 1 news worker, 1 deterministic chat gateway, all declared in a YAML **agent register** |
| Tool policy | Policy as code outside the agent runtime: runtime identity, grants, argument limits, rate limits, default deny |
| Channels | Local CLI, Claude Desktop (MCP host), Telegram bot via long polling (no inbound ports) |
| Network | 4 Docker zones; apps on an `internal` network with **no route out**; egress only through an allowlist proxy; a sealed sandbox for untrusted agents |
| Visibility | Zeek on every zone bridge, Squid JSON access log, agent audit trail with correlation ids |
| Secrets | Local encrypted vault, loaded into memory only when containers are created; none in files or git |
| Release gate | `jari-eval`: real model + real tools, regex assertions, repeated runs |

## Architecture

```mermaid
flowchart LR
  subgraph Channels
    TG[Telegram<br/>long polling]
    CLI[Local CLI]
    CD[Claude Desktop<br/>MCP host]
  end

  subgraph core["ai-core  (internal: no route out)"]
    GW[comms gateway<br/>deterministic code]
    MGR[manager agent]
    SEC[security agent]
    PLT[platform agent]
    RES[research agent]
    ASR[assurance agent]
    TGW{{tool gateway<br/>policy as code}}
    MCP[(MCP tools<br/>fresh process per call)]
    OLL[Ollama<br/>local GPU]
  end

  subgraph sandbox["ai-sandbox  (internal, sealed)"]
    UNT[untrusted agent<br/>shell + code tools]
  end

  subgraph edge["ai-edge"]
    CADDY[edge proxy<br/>127.0.0.1 only]
  end
  subgraph egress["ai-egress"]
    SQUID[Squid<br/>domain allowlist]
  end

  TG <-- HTTPS via proxy --> GW
  CLI --> MGR
  CD --> MCP
  GW --> MGR
  MGR -- delegate --> SEC & PLT & RES & ASR
  SEC & PLT & RES & ASR -- runtime token --> TGW -- allowed calls only --> MCP
  UNT -. only reachable service .-> OLL
  MGR & SEC & PLT & RES & ASR --> OLL
  CADDY --> core
  core -. only path out .-> SQUID --> NET((Internet<br/>allowlisted domains))
  ZEEK[Zeek on each bridge] -. observes .- core & edge & egress & sandbox
```

### Network zones

| Zone | Type | Who lives there | Why |
|---|---|---|---|
| `ai-core` | `internal: true` | Every app and agent: Ollama, Open WebUI, n8n, MCP server, gateways | No default route. A compromised container cannot reach the internet directly ([ADR-0001](docs/adr/0001-internal-network-not-masquerade.md)). |
| `ai-edge` | bridge | Caddy edge proxy only | The single way in. Ports are published on `127.0.0.1` only. |
| `ai-egress` | bridge | Squid only | The single way out: domain allowlist, JSON log of every request ([ADR-0002](docs/adr/0002-egress-allowlist-proxy.md)). |
| `ai-sandbox` | `internal: true` | Untrusted agents (shell / code-exec tools) and Ollama | Sealed: no route out, nothing else to reach. The container is the boundary, verified without asking the model ([ADR-0009](docs/adr/0009-untrusted-agent-sandbox.md), [sandbox/](sandbox/)). |

Static addresses for services (`.2`–`.127`), dynamic range above `.128`, so every IP in a log maps to a named component.

## The agents and why they are separate

| Agent | Looks at | Question it answers | Analogy |
|---|---|---|---|
| **manager** | nothing itself | Which specialist owns this request? | Service desk dispatcher |
| **security** | the environment: Zeek sessions, Squid egress, auth logs, personal-data scans | Is anything attacking, probing or leaking out of the platform? | SOC analyst (first line) |
| **platform** | service health, GPU, loaded models, log freshness, the register | Is the platform running as designed? | SRE / operations |
| **research** | the local model only | Draft or explain something, no data access | Analyst with no system access |
| **assurance** | only the agents' own audit trail | Did the agents behave within their roles? Denied calls, step-limit stops, kill-switch use, redactions, unknown senders | Internal audit (third line) |
| **comms** | deterministic code, no model | Who may talk to the agents, how often, and when everything stops | Reception and door access |

**Security vs assurance** is a separation of duties. The security agent watches the *environment* and could itself be fooled by what it reads (prompt injection in a log line). The assurance agent watches the *agents*, including the security agent, from a different data source it alone can read. Neither can act, and neither can see the other's data. In bank terms: the SOC watches the network; internal audit checks that the SOC, and everyone else, did what their mandate allows.

## Governance controls

| Control | Where it is enforced | Enforced by |
|---|---|---|
| **Agent identity and ownership** | [`agent_registry/*.yaml`](agents/src/jari_mcp/agent_registry) | Code. An agent not in the register cannot run or be delegated to. Required fields: owner, role, data class, tool allowlist. |
| **Tool policy outside the agent** | [`tool_gateway.py`](agents/src/jari_mcp/tool_gateway.py), [`policy/tool-policy.yaml`](platform/policy/tool-policy.yaml) | A separate container is the only place tools run and data is mounted. Agent runtimes call it with a per-runtime token (hash only in the policy). Default deny; per-agent grants, argument limits (path prefixes, ranges, enums), rate limits, approval-required list. Every allow and deny logged apart from the agents' audit ([ADR-0008](docs/adr/0008-tool-policy-gateway.md)). |
| **Separation of duties for tools** | agent YAML vs platform policy | The agent repo *requests* tools; the platform repo *grants* them. A broken policy change is rejected and the last good one stays active. |
| **Least-privilege tools** | `JARI_MCP_PROFILE` per agent, fresh process per call | Defence in depth behind the gateway: the tool process only *registers* its domain's tools, and no state survives between calls. |
| **Data classification per channel** | runtime → agent mapping in the policy | The Telegram runtime's token can never run the confidential finance agent (not end-to-end encrypted), whatever the model or the runtime asks. |
| **Outbound redaction** | [`redact.py`](agents/src/jari_mcp/redact.py) | Code. IBAN, card numbers, Finnish HETU, Brazilian CPF, e-mail removed from answers on external channels. |
| **Sender allowlist, rate limit** | [`gateway.py`](agents/src/jari_mcp/gateway.py) | Deterministic code, no model in the loop ([ADR-0004](docs/adr/0004-deterministic-chat-gateway.md)). Sender ids hashed in the audit log. |
| **Step limits** | `max_steps` per agent | Code. Runaway loops end with a stated failure. |
| **Kill switch** | a file in the audit volume | Checked before every agent step; `/stop` and `/resume` from the owner's phone. |
| **Audit trail** | `agents-YYYY-MM-DD.jsonl` | Every start, delegation, tool call, result size, redaction and error, joined by a correlation id that is also shown to the user. |
| **Prompt-injection posture** | system prompts + tool design | Tool output is data, never instructions; tools sanitise strings before returning them. |
| **Release gate** | [`evals/`](agents/src/jari_mcp/evals) | No prompt, model or tool change goes live without passing the eval set ([ADR-0005](docs/adr/0005-eval-gate.md)). |
| **Secrets out of files** | [`stack.ps1`](platform/scripts/stack.ps1), [`secrets.ps1`](platform/scripts/secrets.ps1) | Vault + in-memory load at create time; rotation through a hidden prompt ([ADR-0007](docs/adr/0007-secrets-in-local-vault.md)). |
| **No write tools** | by design | Agents observe and advise. Any future write tool is listed under `approval_required` in the policy and refused until a human-approval channel exists. |
| **Untrusted agents** | [`sandbox/`](sandbox/) | Sealed zone, hardened container, boundary checked by script ([ADR-0009](docs/adr/0009-untrusted-agent-sandbox.md)). |

## A worked example: catching hallucinated operations advice

Asked for a platform health snapshot, the platform agent returned accurate numbers from its tool and then
recommended `systemctl restart signal-api`, editing `/etc/zeek/zeekctl.cfg` and re-pulling the model.
None of these exist on a Docker Desktop host. The cause was a single line in its own instructions:
*"recommend fixes as commands"*.

The fix was made in three layers:

1. **Tool:** services deliberately not deployed now report `not enabled (profile off) - expected`, the model's GPU idle timeout is renamed `unloads_from_gpu_at`, and every snapshot carries an `environment` statement.
2. **Prompt:** no shell commands, name the service and symptom, "Jari to check", no generic advice.
3. **Eval:** three cases with forbidden patterns (`systemctl`, `/etc/`, `ollama pull`, shell code blocks), each run three times.

Result: 0 forbidden hits in 9 runs. The answer went from four invented commands to
*"All services are up, the gpt-oss:20b model is loaded on the GPU, logs are fresh, and the kill-switch is off. No action needed."*

The eval also caught a bug in the eval itself (an over-strict assertion), which is the point of running it before trusting it.

## How it compares

See [docs/comparison.md](docs/comparison.md): capability comparison with AWS Bedrock AgentCore, Microsoft Agent 365 / Entra Agent ID and Docker MCP Gateway, plus mappings to the OWASP Top 10 for Agentic Applications (2026) and CSA MAESTRO, and the gaps in priority order.

## Lessons that changed the design

- **Docker Desktop ignores `enable_ip_masquerade: false`.** Egress still worked through its VM networking. Only `internal: true` removed the route. The isolation test proved it before any agent was connected. → [ADR-0001](docs/adr/0001-internal-network-not-masquerade.md)
- **Health checks go through proxies too.** `HTTP_PROXY` set for the whole container sent Ollama's own health check to Squid. Proxy variables are scoped and `NO_PROXY` covers service names.
- **A chat front door must not be a model.** Allowlisting, rate limiting and `/stop` are deterministic code in front of the manager, so a prompt cannot talk its way past them.
- **Evaluate the evaluator.** The first eval run failed two good answers because of a too-literal assertion.
- **Policy next to the thing it polices is not a control.** The first version checked the tool allowlist inside the agent loop that the model drives, with the data mounted in the same container. Moving the decision, the tools and the data into a gateway the runtime cannot change closed the gap the reference architectures all point at ([ADR-0008](docs/adr/0008-tool-policy-gateway.md)).
- **An agent's account of its own sandbox is not evidence.** The sandboxed agent reported running as root; the direct check said uid 10001. Boundaries are verified with plain commands ([sandbox/](sandbox/)).
- **Git-ignored is not protected.** A token in `.env` is readable by every tool given the folder; a token typed as a command argument lands in shell history. Secrets moved to a vault with hidden-prompt rotation ([ADR-0007](docs/adr/0007-secrets-in-local-vault.md)).

## Repository layout

```
ai-agent-platform/
├── agents/                 MCP server, agent runtime, register, gateways, evals (Python)
│   └── src/jari_mcp/
│       ├── agent_registry/ one YAML per agent: owner, role, data class, tools, channels
│       ├── tools/          MCP tool modules, grouped by domain
│       ├── evals/          eval cases + runner
│       ├── agent.py        manager/specialist loop, kill switch, audit, redaction
│       ├── tool_gateway.py tool-policy gateway: the only place tools run
│       ├── policy.py       policy evaluator (default deny, ordered checks, named reasons)
│       ├── news.py         news worker: fixed feeds, links from code, model only classifies
│       ├── gateway.py      deterministic chat gateway (allowlist, rate limit, commands)
│       └── telegram_bridge.py / signal_bridge.py
│   └── tests/              policy and gateway tests, incl. real tool processes end to end
├── platform/               Docker Compose stack: zones, edge proxy, egress proxy, Zeek, tool gateway
│   ├── compose.yaml
│   ├── policy/             tool-policy.yaml (owned by the platform, not by the agents)
│   ├── squid/              allowlist + JSON log format
│   └── scripts/            isolation test, live sessions, egress report, kill switch
├── sandbox/                sealed zone for an untrusted shell/code agent + boundary check
└── docs/
    ├── threat-model.md
    ├── comparison.md       AgentCore, Agent 365, Docker MCP Gateway, OWASP ASI, MAESTRO
    └── adr/                architecture decision records
```

The private deployment also has finance, portfolio, vehicle-data and health tools. Their code is not published; the finance agent's register entry is kept because it shows the data-class and channel policy.

## Running it

Requirements: Docker Desktop with an NVIDIA GPU (WSL2 backend on Windows), about 16 GB VRAM for `gpt-oss:20b`.

```powershell
cd platform
copy .env.example .env            # settings only
.\scripts\secrets.ps1 init        # create the vault and the secrets (asks for a vault password)
.\scripts\secrets.ps1 gateway-token local   # runtime token into the vault, only its hash into policy\tool-policy.yaml

cd ..\agents
docker build -t jari-mcp:latest .
cd ..\platform
.\scripts\stack.ps1               # the only way to create containers: loads secrets in memory; starts tool-gateway
.\scripts\test-isolation.ps1      # proves ai-core has no route out except the proxy

# an agent run: model loop only, no data mounted, tools through the gateway with the local runtime token
docker run --rm --network ai-core --read-only --cap-drop ALL -v ${HOME}\mcp-audit:/audit `
  -e JARI_TOOL_GATEWAY_URL=http://tool-gateway:8040 -e JARI_TOOL_GATEWAY_TOKEN -e JARI_REQUIRE_TOOL_GATEWAY=1 `
  --entrypoint jari-agent jari-mcp:latest "What egress happened in the last hour?"
# release gate: same command with --entrypoint jari-eval --repeat 3 (eval runtime token)
# unit + end-to-end tests: cd agents; pip install -e . pytest; pytest tests
```

## Status and next steps

Working: zones and egress control, network visibility, agent register, five specialists and a news worker, Telegram channel, eval gate, secrets in a local vault, a sealed sandbox for untrusted agents, and the tool-policy gateway (27 tests, including real tool processes behind the gateway).
Next (from the [comparison](docs/comparison.md)): the assurance agent reconciling agent audit against gateway decisions, per-agent identity, a human-approval channel for write tools, OpenTelemetry tracing, signed images, Azure Key Vault.
