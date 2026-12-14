# ADR-0002: Egress through a domain-allowlist proxy with JSON logging

**Status:** Accepted

## Context
Some components need the internet: model registry pulls, n8n community nodes, the Telegram Bot API. We need to allow these without opening general egress, and see every request.

Options considered: host firewall rules per IP (brittle with CDNs), a transparent proxy (needs privileged networking on Docker Desktop), an explicit forward proxy with a domain allowlist.

## Decision
Squid on a dedicated `ai-egress` zone, reachable from `ai-core`, with a one-domain-per-line allowlist and a JSON access log (timestamp, client IP, method, URL/host, status, bytes, duration).

## Consequences
- Adding a dependency is a reviewed one-line change, visible in git history.
- Denied requests are themselves a signal: `egress-log.ps1 -Denied` shows what something tried to reach.
- HTTPS is tunnelled (CONNECT), so we see the host but not the path. Acceptable here; TLS interception would add a CA to manage and is out of scope.
- Client IPs in the log map to named services because of the static address plan.
