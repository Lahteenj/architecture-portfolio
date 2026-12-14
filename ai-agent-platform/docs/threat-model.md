# Threat model (summary)

Scope: the agent platform on a single workstation, its chat channel, and the data it reads (network logs, platform state, personal files in an allow-listed folder).

| # | Threat | Example | Controls | Residual risk |
|---|---|---|---|---|
| T1 | Unauthorised use of the bot | Someone finds the bot's username and asks it questions | Sender allowlist in deterministic gateway, private chats only, hashed audit of refused senders | Low |
| T2 | Stolen bot token | Token pasted in a chat, typed on a command line, or committed to git | Token only in an encrypted vault, loaded in memory at create time; rotation through a hidden prompt; leak check before publishing; long polling only, so the token cannot redirect inbound traffic | Low-medium: no independent read log until Azure Key Vault |
| T3 | Prompt injection through tool data | A log line or domain name containing "ignore previous instructions" | Tools sanitise strings; prompts state tool output is data; agents have no write tools; even a hijacked agent only gets what the gateway policy grants | Low (no actuators) |
| T4 | Data exfiltration by a compromised container | A dependency phones home | `ai-core` has no route out; only allowlisted domains via Squid; every request logged; Zeek on each bridge | Low |
| T5 | Confidential data on an insecure channel | Finance totals sent over Telegram | `data_class` + `channels_denied` enforced in code; outbound redaction of IBAN, cards, HETU, CPF, e-mail | Low |
| T6 | Agent overreach | Manager calls tools of another domain, or a tool with a path outside its folder | Tool gateway outside the runtime: default deny, per-agent grants, argument limits, rate limits; MCP profile per agent behind it; step limits | Low |
| T10 | Subverted agent runtime | Injection or a bug makes the agent loop ignore its own allowlist | Runtimes hold no data and start no tools; the gateway checks a runtime token and its own policy; `JARI_REQUIRE_TOOL_GATEWAY` fails closed | Low |
| T11 | Untrusted third-party agent | A code-executing agent tries the network, the host or neighbours | Sealed sandbox zone, non-root read-only container, no mounts, boundary test script | Low |
| T7 | Runaway or misbehaving agent | Loop, flood of messages | `max_steps`, rate limit, kill switch checked before every step, `/stop` from phone | Low |
| T8 | Confident wrong advice | Agent invents commands or files | Environment stated in tool output, prompt rules, eval gate with forbidden patterns | Medium: evals only cover known failure modes |
| T9 | Loss of evidence | Audit log deleted or not written | Append-only JSONL with correlation ids; assurance agent reviews it; read-only mounts for agents that only read | Medium: logs are local, no off-host copy yet |

Next controls: reconcile agent audit against gateway decisions, per-agent identity, off-host log shipping, Azure Key Vault, approval workflow before the first write tool. See [comparison.md](comparison.md).
