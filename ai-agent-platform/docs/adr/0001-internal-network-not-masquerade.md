# ADR-0001: Contain apps with an internal network, not by disabling masquerade

**Status:** Accepted

## Context
Agents and model servers must not reach the internet directly. The first design used a normal bridge network with `com.docker.network.bridge.enable_ip_masquerade: "false"`, which on a Linux host removes NAT and therefore the way out.

The isolation test showed direct egress still returned HTTP 200. On Docker Desktop, container traffic leaves through the desktop VM's own networking layer, which does not depend on the bridge's masquerade setting.

## Decision
All application containers live only on `ai-core`, declared `internal: true`. That network has no gateway at all. The only ways across the boundary are two dual-homed proxies: Caddy (in) and Squid (out).

## Consequences
- Containment holds on Docker Desktop and on Linux alike; it does not depend on host NAT behaviour.
- External DNS does not resolve inside `ai-core`. Every outbound client must be configured for the proxy (`HTTP(S)_PROXY`), and `NO_PROXY` must cover internal service names.
- Publishing a port from an internal container is impossible, so every UI goes through the edge proxy.
- A repeatable test (`scripts/test-isolation.ps1`) asserts direct egress fails and proxied egress to an allowlisted domain works. It runs after every network change.
