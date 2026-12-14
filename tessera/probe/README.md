# Path probe

Checks reachability every minute and traces the route every 30 minutes, from WSL, the way SolarWinds NetPath
does: everything it sends is **TCP to the service's own port** (default 443). No ping and no UDP traceroute
go out, so the firewall needs nothing opened outbound beyond what the services already use.

What has to come **back in** is ICMP type 11 (time exceeded): every router answers an expiring probe with it.
That is true of NetPath and every TTL-based tool. On the PA-440 it arrives as a reply to the allowed outbound
session. WSL is used rather than a container because Docker Desktop's network does not pass those replies back.

* **Reachability**: three TCP handshakes per target per minute. A reset (port closed) still proves the host is
  reachable; only timeouts count as loss.
* **Route**: TCP traceroute in 6 rounds, each with its own fixed source port. A load balancer keeps one flow on
  one path, so each round is a real path, and the links between routers are observed rather than guessed.
* **Who runs each router**: AS number and operator name from Team Cymru's IP-to-ASN service, queried over plain
  DNS (no WHOIS port 43 needed) and cached for a week in `traces/asn-cache.json`.

* `tessera_probe.py`: the probe. Standard library only; uses `traceroute` (TCP mode).
* `targets.json`: the starting list, copied to `..\targets\targets.json` on first start; after that, add and remove targets in Tessera (**Paths → Manage targets**). Each target has with `port` per target (default 443) and `hops`: `icmp` (default, per-hop probes as ICMP echo with expiring TTL) or `tcp` (strictly TCP only). Edit freely; it is re-read every minute. Up to 20 targets.
* `install-probe.ps1`: installs traceroute in WSL, does one test round, and registers the scheduled
  task **Tessera path probe** (at logon, no window, restarts if it stops). `-Uninstall` removes it.

Output goes to `..\traces\` (git-ignored): `latest.json` for Tessera, `history-YYYYMMDD.jsonl` kept 7 days.

## Reading the Paths tab

* A target is **down** after 2 failed checks in a row (one lost minute is noise, not an outage). The route
  is traced again at once, so the card shows where the path now stops (amber box).
* **Several boxes at one hop** are routers that share the load: per-flow load balancing (ECMP) or
  redundant links. Each round of traceroute uses new ports, so different flows take different routers.
* `* * *` is a router that does not answer traceroute. Common and not a fault.
* **Route changed** means the set of routers differs from the previous trace; the routers that left the path are listed.

## WSL networking

In the default NAT mode the first hop is the WSL virtual switch (172.x), then the laptop's own path. With
`networkingMode=mirrored` in `%USERPROFILE%\.wslconfig` WSL shares the laptop's network and that first hop disappears.
