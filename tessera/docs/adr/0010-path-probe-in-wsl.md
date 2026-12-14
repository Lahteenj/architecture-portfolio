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

## Update (v0.6): per-hop monitoring, replay and fault location
* Every minute, besides the handshake check, one TCP trace with a fixed flow and 3 probes per hop gives
  latency and loss for every router (like mtr, TCP only). Full traces and hop stats are kept for 7 days.
* **Where does a problem start?** Each hop is compared with its own median over the last 24 h. A hop is blamed
  only when its excess latency or loss carries on to every later hop that answers, up to the destination.
  Routers answer probes at low priority, so a spike that does not persist downstream is the router, not the path.
* Each link shows the latency it adds (router minus the router before it); the largest jump is highlighted.
* Hovering the 24 h timeline replays the route and hop numbers of that moment.
* Silence is not a route change: a change needs a hop where both traces got answers and share no router.
  (The first TCP version mislabelled routers that stopped answering as "left the path".)
* Per-hop probes default to ICMP echo with a TTL that expires exactly at each hop (the firewalking idea):
  on a real route, provider routers answered ICMP but stayed silent for TCP probes. `"hops": "tcp"` on a target
  keeps it strictly TCP. The service check itself stays a TCP handshake to the service port.
* A router that never answers but has answering hops after it is drawn as forwarding (faint solid line):
  the traffic demonstrably passes it. Dotted lines remain for paths that really stop.
* Hops are grouped into bands by network operator (AS number and name), so a fault reads as "inside the
  provider" or "at the handover to transit".
