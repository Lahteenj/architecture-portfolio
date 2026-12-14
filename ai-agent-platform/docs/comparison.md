# How this design compares

This platform was built at home-lab scale, but the controls were chosen to answer the same questions enterprise agent platforms answer. This page compares it with the main reference architectures and frameworks as of December 2026, and is honest about the gaps.

## Reference points

| Reference | What it is | Core idea |
|---|---|---|
| **AWS Bedrock AgentCore** | Managed agent platform | Runtime with per-session microVM isolation, Identity, a Gateway in front of tools, a Policy engine (Cedar-compatible) enforced at the gateway outside the agent's code, Observability and Evaluations as separate services. |
| **Microsoft Agent 365 + Entra Agent ID** | Agent control plane in the Microsoft 365 / Entra estate | Identity-first governance: every agent gets a first-class identity, a unified agent registry, Conditional Access, access reviews and lifecycle, like a workforce identity. |
| **Docker MCP Gateway** | Open-source MCP proxy | One enforcement point between agents and MCP servers: containerised servers, tool allowlists per profile, interceptors that inspect, modify or block calls, secrets kept out of plain environment variables, call logging. |
| **Google: Secure AI Agents** | Principles paper (aligned with SAIF) | Hybrid defence in depth: deterministic controls plus reasoning-based defences. Three principles: well-defined human controllers, limited powers, observable actions and planning. |
| **OWASP Top 10 for Agentic Applications (2026)** | Risk list ASI01–ASI10 | Goal hijack, tool misuse, identity and privilege abuse, supply chain, code execution, memory poisoning, inter-agent communication, cascading failures, human trust exploitation, rogue agents. Principle of *least agency*. |
| **CSA MAESTRO** | Threat-modelling framework | Seven layers: foundation models, data operations, agent frameworks, deployment and infrastructure, evaluation and observability, security and compliance (vertical), agent ecosystem. |

## Capability comparison

| Capability | This platform | AgentCore | Agent 365 / Entra | Docker MCP Gateway |
|---|---|---|---|---|
| **Agent inventory** | YAML register, validated at load; unregistered agents cannot run | Registry | Unified agent registry | Server catalog / profiles |
| **Agent identity** | Name + owner in the register; agents share the container's runtime identity | Per-session identity, token vault, OAuth on-behalf-of | First-class Entra identity, Conditional Access, access reviews | n/a (client identity) |
| **Tool authorisation** | Tool gateway: per-runtime token, per-agent grants, argument limits, rate limits, approval list, default deny; MCP profile per agent behind it | Cedar policy at the gateway, outside agent code; interceptors | RBAC/ABAC on resources the agent reaches | Tool allowlist per profile; interceptors |
| **Where policy is enforced** | **Gateway (separate container, policy file owned by the platform repo); runtimes hold no data and start no tools** | Gateway (separate service) | Identity provider + resource | Gateway (separate process) |
| **Runtime isolation** | Read-only, cap-drop-all containers; a fresh tool process per call; untrusted agents in a sealed sandbox zone | Firecracker microVM per session | Depends on hosting | Container per MCP server |
| **Network containment** | **Internal-only network, no route out; single allowlist egress proxy; Zeek on every bridge** | VPC, private endpoints, VPC Lattice egress | Network controls for agents (Secure Web and AI Gateway) | Network controls per server |
| **Secrets** | PowerShell SecretStore; loaded in memory at create time; never in `.env` or git | Identity token vault | Entra-managed credentials | Secret store, not env files |
| **Observability** | JSONL agent audit and a separate gateway decision log, joined by correlation ids; Squid and Zeek logs; assurance agent reviews the audit | CloudWatch + OpenTelemetry traces | Logging, reporting, security signals | Call logging |
| **Evaluation** | Eval gate (real model + tools, forbidden patterns, repeated runs) before release | Evaluations service, batch evaluations | n/a | n/a |
| **Human control** | Owner-only chat channel, `/stop` kill switch checked before every step, no write tools | Policy + human-in-the-loop patterns | Lifecycle, disable, Conditional Access | Block via interceptor |
| **Models** | Local only, no data leaves the host | Hosted (Bedrock and others) | Hosted | Any |

## Mapping to the OWASP Agentic Top 10

| Risk | Mitigation here | Status |
|---|---|---|
| ASI01 Agent goal hijack | Tool output treated as data; tools sanitise strings; specialists cannot act (no write tools) | Partial: depends on the model for detection, limited by lack of actuators |
| ASI02 Tool misuse | Gateway policy outside the runtime: grants, argument constraints (paths, ranges, enums), rate limits; read-only tools | Strong |
| ASI03 Identity and privilege abuse | No inherited user credentials; a token per runtime (hash only in the policy) decides which agents it may run | Partial: per-runtime, not per-agent identity |
| ASI04 Agentic supply chain | Pinned images, egress allowlist limits what a compromised dependency can reach | Partial: no image signing or MCP server verification yet |
| ASI05 Unexpected code execution | No code-execution tools on the platform; third-party agents that execute code run in a sealed sandbox zone, boundary verified by script | Strong (by design) |
| ASI06 Memory and context poisoning | No persistent agent memory or RAG yet | n/a today, needed before adding RAG |
| ASI07 Insecure inter-agent communication | Delegation is in-process function calls, no network agent-to-agent protocol | Strong today, revisit with A2A |
| ASI08 Cascading failures | One delegation level, step limits, rate limits, kill switch | Strong |
| ASI09 Human-agent trust exploitation | Eval gate against invented advice; correlation id on every answer; agents may not instruct changes | Partial |
| ASI10 Rogue agents | Register, audit trail, separate assurance agent, kill switch | Partial: review is periodic, not real-time |

## Mapping to MAESTRO layers

| Layer | Here |
|---|---|
| 1 Foundation models | Local `gpt-oss:20b`; abliterated models never get tools (ADR-0006) |
| 2 Data operations | Read-only mounts, allow-listed folders, redaction on external channels |
| 3 Agent frameworks | Manager/specialist pattern, register, tool profiles, step limits |
| 4 Deployment and infrastructure | Four network zones (incl. sealed sandbox), egress proxy, tool gateway, hardened containers, SecretStore |
| 5 Evaluation and observability | Eval gate, audit JSONL, Squid + Zeek, platform agent |
| 6 Security and compliance | Data classes, channel denial, kill switch, assurance agent, threat model |
| 7 Agent ecosystem | Single owner, private chat only, no external agents |

## What this design does better than the usual starting point

- **Containment is structural.** Most guidance starts from identity and policy; here, even a fully compromised agent container has no route to the internet except allowlisted domains, and every attempt is logged.
- **The chat front door has no model in it.** Allowlist, rate limit and kill switch cannot be argued with.
- **Policy is owned by someone other than the agent.** Agent definitions request tools; a separate repo grants them, and a gateway the runtime cannot change enforces it.
- **Behaviour is tested, not assumed.** The eval gate came from a real incident (invented operations advice) and now blocks that class of failure.

## Gaps, in priority order

1. ~~**Policy outside the agent runtime.**~~ **Closed in v0.7** ([ADR-0008](adr/0008-tool-policy-gateway.md)): a tool gateway in its own container, policy as code in the platform repo, separate decision log. Remaining: the runtime-to-gateway API is a narrow JSON API, not MCP-native (Streamable HTTP + OAuth 2.1 is on the roadmap); the policy language is YAML, could compile to Cedar.
2. **Per-agent identity.** Tokens identify runtimes (telegram, local, eval), and the policy decides which agents each may run; agents inside one runtime still share that identity. With Entra Agent ID or workload identities, each agent could hold its own credential with its own access review.
3. **Tracing.** JSONL with correlation ids works; OpenTelemetry would allow standard tooling and span-level timing.
4. **Supply chain.** Sign and verify images and MCP servers; pin digests rather than tags.
5. **Real-time assurance.** The assurance agent reviews on request; a deterministic detector on the audit stream (denials, redactions, kill-switch events) would alert immediately, and should reconcile the agents' audit against the gateway's decisions.
6. **Secrets.** Move from the local SecretStore to Azure Key Vault for an access log of every read, and to file-mounted secrets instead of environment variables.

## Sources

- [Amazon Bedrock AgentCore developer guide](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/what-is-bedrock-agentcore.html)
- [Secure AI agents with Policy and interceptors in AgentCore Gateway](https://aws.amazon.com/blogs/machine-learning/secure-ai-agents-with-policy-and-lambda-interceptors-in-amazon-bedrock-agentcore-gateway/)
- [Microsoft Entra Agent ID capabilities in Agent 365](https://learn.microsoft.com/en-us/microsoft-agent-365/admin/capabilities-entra)
- [Agent registry convergence (Entra / Agent 365)](https://learn.microsoft.com/en-us/entra/agent-id/agent-registry-convergence)
- [Docker MCP Gateway documentation](https://docs.docker.com/ai/mcp-gateway/) and [MCP security guide](https://www.docker.com/blog/mcp-security-explained/)
- [Google's Approach for Secure AI Agents](https://research.google/pubs/an-introduction-to-googles-approach-for-secure-ai-agents/)
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [CSA MAESTRO threat-modelling framework](https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro)
