# Tessera

**Micro-segmentation map for container platforms.** Tessera shows every container, every flow between them and every tag, and checks the observed traffic against a tag-based segmentation policy. Network sensor, egress proxy and firewall logs land in one timeline.

![Tessera map](docs/img/map.png)

Built for the jari-stack home lab (Docker Desktop, four network zones, Zeek on every bridge, Squid egress, Palo Alto at the perimeter), but nothing in it is lab-specific: point it at a Docker API and Zeek logs and it works.

## What it does

| | |
|---|---|
| **Inventory** | Containers, networks, IPs and published ports from the Docker API (read-only). Short-lived containers are caught from Docker events and remembered for 7 days, so a flow from a container that has already exited still has a name. |
| **Zones** | Each Docker network is a zone, drawn as a box. Gateways joining several networks sit in the zone they open to. Host-network sensors and the outside world get their own zones. |
| **Auto-tagging** | Tags from the container **name** and **image** (regex rules), Docker **labels** (`tessera.tags=a,b`), **zone** membership, and observed **traffic** (`internet-consumer`, `model-client`, `ui-exposed`, `direct-internet`, `noisy`). Every tag shows where it came from. |
| **Flows** | Zeek `conn.log` from every bridge, aggregated per source, destination and port: sessions, bytes, failed attempts, first and last seen. |
| **Policy** | Tag-to-tag allow rules in YAML. Every flow is *allowed*, a *violation*, or *unknown* (no policy). The UI can **propose a baseline** from the observed window, a starting point that you review. |
| **Events** | One timeline across sources: policy violations, direct internet access (critical), repeated failed connections (Zeek), egress denied by the allowlist (Squid), and Palo Alto threat and deny logs. |
| **Perimeter** | Palo Alto traffic summary (applications, zone pairs, actions) from CSV or syslog exports, plus the **configuration**: zones, security rules, NAT, address objects and routes, with rule-base findings (any→any, untrust→any, no security profile, App-ID not used, shadowed rules, no logging). |
| **Routing** | Per container, the routing table worked out from the Docker network config: connected subnets and whether a default route out exists and through which zone. Firewall routes come from the config export or `show routing route` output. |
| **Threat intel** | Squid domains, external IPs and firewall addresses checked against abuse.ch URLhaus, ThreatFox, Feodo Tracker and Spamhaus DROP. Hits are critical. Feeds come from a separate updater; the viewer never goes online ([ADR-0006](docs/adr/0006-threat-intel-separate-updater.md)). |
| **Onboarding** | Every new workload, whatever its kind, lands in a review queue: **containers** (Docker), **on-prem servers** (seen by the Palo Alto, named from its address objects), **Azure** resources (VMs, AKS, App Service, Container Apps from an `az` export). Approve with owner, role and purpose, optionally turning its observed flows into role-based rules, or reject (Tessera shows the command; it never blocks). One-off agent runs are approved once per image ([ADR-0008](docs/adr/0008-workload-onboarding.md)). |
| **Should this be allowed?** | Each flow is checked against a **service catalog** of known flows with links to the vendor documentation (Ollama, Open WebUI, n8n, Squid, Telegram, ...). Unidentified sources get a **behaviour fingerprint** ("behaves like comms-agent") instead of an allow button. **Allow** writes one role-based rule; an optional **local-AI** opinion comes from your own Ollama, offline and advisory ([ADR-0009](docs/adr/0009-flow-advisor.md)). |
| **Firewall on the map** | The Palo Alto is a node between the home LAN and the internet, built from its traffic logs: busiest LAN hosts, applications, denies. Container traffic to the internet is drawn through it. Firewall flows are never judged by container policy. |
| **Internet noise** | Traffic from the internet that the firewall **blocked** (scanners, bots) gets its own tab: attempts per hour, top sources, port scanners, sources in threat feeds. Kept out of Events. Anything from the internet the firewall **allowed** is a high event: unusual on a corporate-style network. |
| **Paths** | A probe in WSL checks each service every minute with a TCP handshake and traces the route with TCP, in the style of SolarWinds NetPath: nothing but TCP to the service port goes out. Six fixed-flow rounds reveal load-balanced routers **and the links between them**; each router is labelled with its operator (AS) via DNS. Every minute it also measures latency and loss per router, shows the latency each link adds, and marks **where a problem starts**: the first hop whose excess carries on to the destination, judged against its own 24 h baseline. Hover the timeline to replay the route of any moment ([ADR-0010](docs/adr/0010-path-probe-in-wsl.md)). |
| **Naming what was anonymous** | Containers started without a name are shown as *image · name* and flagged; a `tessera.name` label names and merges them. Unknown addresses that behave like a known workload get a hint ("≈ telegram-bridge"); stale ones are hidden behind a toggle. |
| **CVEs by exposure** | Trivy image reports joined to containers and ranked by observed exposure. CVEs on CISA's exploited-in-the-wild list weigh most ([ADR-0007](docs/adr/0007-cves-by-exposure.md)). |

| Paths | Firewall | Internet noise |
|---|---|---|
| ![](docs/img/paths.png) | ![](docs/img/firewall.png) | ![](docs/img/noise.png) |
| **Events** | **Onboarding** | **Policy** |
| ![](docs/img/events.png) | ![](docs/img/onboarding.png) | ![](docs/img/policy.png) |

Screenshots come from a synthetic lab (`python tests/make_demo_data.py demo`): documentation address ranges, no real logs.

## Design: a security tool must not become the weak point

```
 browser ──127.0.0.1:8088──► edge-proxy ──► tessera ──(tessera-ctl, internal)──► docker-ro ──► docker.sock
                                              │                                  GET containers, networks, events only
                                              ├── /logs:ro (Zeek, Squid)   /panos:ro (Palo Alto)   /scans:ro (Trivy)
                                              └── /intel:ro ◄── tessera-intel ──► egress-proxy ──► 5 feed hosts only
```

- **Observe, don't enforce.** Tessera reports and recommends; it cannot change a container, a network or a firewall rule ([ADR-0002](docs/adr/0002-observe-not-enforce.md)).
- **Read-only Docker access.** Tessera never mounts `docker.sock`. A socket proxy allows only `GET` on containers, networks and events, on a private network that only Tessera joins ([ADR-0001](docs/adr/0001-read-only-docker-api.md)).
- **No internet.** Tessera lives on `ai-core` (`internal: true`) and needs no egress. Its UI libraries are vendored, not loaded from a CDN.
- **Localhost UI, hardened against the browser** ([ADR-0004](docs/adr/0004-localhost-ui-hardening.md)): Host-header allowlist (DNS rebinding), a custom header plus origin check on every write (cross-site requests), no CORS, strict CSP, no framing. Everything from logs is HTML-escaped before display.
- **Validated writes only.** The UI can change two files, the tag rules and the policy. Both are parsed and validated before saving; a broken file is refused with the reason.
- **Hardened container.** Non-root, read-only root filesystem, all capabilities dropped, `no-new-privileges`.
- **Firewall logs by file, not by listener.** A syslog listener would open a port to the home network; exported files do not ([ADR-0005](docs/adr/0005-firewall-logs-by-file.md)).

## Run it

Requires jari-stack running (it creates the `ai-core` network and the logs).

```powershell
cd C:\dev\tessera
copy .env.example .env        # check JARI_STACK_DIR and TZ
.\start-tessera.cmd           # build, start, publish :8088 via the edge proxy
```

Then open http://localhost:8088.

Into `panos/`:
- **Logs:** Monitor > Logs > Traffic / Threat > Export to CSV
- **Config:** Device > Setup > Operations > Export named configuration snapshot (`*.xml`). Password hashes and keys in it are never read.
- **Live routes (optional):** the output of `show routing route`, saved as `routes.txt`

CVEs: run `scripts\scan-images.cmd` (Trivy), then refresh.

Azure: `az login`, then `scripts\export-azure.cmd` (Reader role is enough; writes to `inventory/`).

First run: open **Onboarding** and approve what is running today as the baseline. From then on, anything new waits there for review.

## Tag rules and policy

Defaults are in [`src/tessera/defaults`](src/tessera/defaults). Once edited in the UI, your versions live in the `tessera-config` volume.

```yaml
# tags.yaml
name_rules:
  - {match: "^ollama", tags: [ai-model, gpu]}
traffic_rules:
  - {when: {talks_to: egress-gateway}, tag: internet-consumer}
  - {when: {talks_to: internet, unless: egress-gateway}, tag: direct-internet}

# policy.yaml
rules:
  - {name: models-for-clients, from: ai-client, to: ai-model, ports: [11434]}
  - {name: all-out-via-proxy,  from: "*",       to: egress-gateway, ports: [3128]}
```

Selectors: a tag, `tag:<t>`, `zone:<network>`, `name:<container>`, `internet`, `host`, or `*`.

## Develop

```bash
pip install -e ".[test]"
pytest                                   # 41 tests: parsers, tagging, policy, intel, CVEs, routes, onboarding, advisor, UI hardening
TESSERA_LOGS_DIR=/path/to/logs python tests/dev_server.py   # UI on :8088 with fixture inventory
```

## Roadmap

- **Enforcement as a separate, explicit step:** generate `DOCKER-USER` iptables rules or network moves from the policy, reviewed before applying.
- Palo Alto: XML API collector with a read-only admin role (config, routes, interfaces, hourly); map NAT addresses to containers; syslog collector on a dedicated listener.
- Policy drift alerts to the Telegram comms gateway.
- OpenTelemetry export; per-flow history charts.

Third-party: [Cytoscape.js](https://js.cytoscape.org) and cytoscape-fcose (MIT), vendored in `src/tessera/static/vendor`.
