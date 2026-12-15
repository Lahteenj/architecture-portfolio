# Architecture portfolio

Security and infrastructure architecture work: designs, decisions, and working reference implementations.

| Section | What it is |
|---|---|
| [**Governed local AI agents**](ai-agent-platform/) | A multi-agent platform on a single GPU workstation, built to show how agentic AI is governed: network zoning, egress allowlist, agent register, a **tool-policy gateway outside the agent runtime**, a sealed sandbox for untrusted agents, audit, kill switch and an eval gate. Working code, tested. |
| [**Tessera: micro-segmentation map**](tessera/) | Live map of containers, zones and flows, auto-tagged and checked against a segmentation policy; Palo Alto logs and config, threat intel, CVEs by exposure, workload onboarding, and NetPath-style route monitoring with load-balanced paths. Observe-only by design. Working code, tested. |
| [**Azure landing zone**](azure-landing-zone/) | Landing zone architecture: management groups, network topology, identity, policy and security operations. |
| [**Firewall architecture**](firewall/) | Zoning, rule-base structure and sanitised configuration excerpts. |
| [**Website and contact form**](site/) | Static landing page for this portfolio (Cloudflare Pages) and a [contact Worker](contact-worker/) that e-mails the owner without publishing an address: origin allowlist, Turnstile, honeypot, rate limit, strict validation and CSP. Working code, tested. |
| [**Tools**](tools/) | `sanitize_config.py` (publish real configs safely) and `leak_check.py` (pre-publish secret and PII scan). |

## How this repository is kept safe to publish

- Nothing in here comes from an employer or customer environment without permission.
- Configurations are sanitised with consistent fake values (RFC 5737 / 3849 documentation ranges) and read by a human.
- `python tools/leak_check.py` runs before every push. It looks for tokens, keys, passwords, GUIDs, e-mail addresses, public IPs and a private deny-list of personal terms.
- Each section explains *why*, not only *what*: decisions are recorded as ADRs.
- Screenshots come from synthetic demo data (documentation address ranges), never from a real environment.
