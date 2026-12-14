# ADR-0010: Path probe runs in WSL, not in a container

**Status:** accepted · 2026-12-13

## Context
Tessera should show whether key destinations are reachable (checked every minute) and which routers the
traffic crosses, including redundant routers that share the load. Docker Desktop's userspace network does
not pass back ICMP "time exceeded" replies, so a traceroute from a container stops at the first hop.

## Decision
A small standard-library probe runs as root in the WSL Ubuntu distro, started at logon by a per-user scheduled
task (`conhost --headless`, restart on failure). Modelled on SolarWinds NetPath, it sends only TCP to each
service's own port: a TCP handshake check every minute, and a TCP traceroute every 30 minutes and on every
up/down change. The trace runs 6 rounds, each with a fixed source port: load balancers keep a flow on one path,
so each round is one real path and the links between routers are observed (the Paris traceroute idea).
Routers are labelled with their operator from Team Cymru's IP-to-ASN service over DNS. Trace work runs in a
small thread pool so it never delays the minute checks. Output: `traces/latest.json`, mounted read-only in Tessera.

## Consequences
* Tessera itself stays without raw sockets, capabilities or internet access: the probe is the only part
  that sends packets, and it sends only ping and traceroute to a list the owner edits (`probe/targets.json`).
* A target counts as down after two failed checks, to avoid alarms from a single lost minute.
* No ping or UDP traceroute needs to be allowed outbound; ICMP time-exceeded must be allowed back in (as for
  NetPath). Firewalls that do not decrement TTL (often the case for the local firewall) do not appear as a hop.
* Six fixed-flow rounds find most ECMP paths but are not a full Multipath Detection Algorithm (scamper
  `tracelb`, or NetPath's proprietary probing); raise FLOW_ROUNDS or swap in scamper for exhaustive enumeration.
* In WSL NAT mode the first hop is the virtual switch; mirrored networking removes it.
* If the probe stops writing for 5 minutes, Tessera raises a "Path probe not reporting" event: monitoring is
  itself monitored.
