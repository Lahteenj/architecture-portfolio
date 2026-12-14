# ADR-0007: Rank CVEs by observed exposure, scan outside the viewer

**Status:** Accepted

**Context.** Traffic does not carry CVEs; software does. A raw scanner report lists hundreds of findings per image, most in containers that nothing can reach. What a defender needs is which vulnerable component is actually exposed.

**Decision.** Trivy scans the images of running containers from a host script (`scripts/scan-images.ps1`) and writes JSON reports to a read-only folder. Tessera joins each report to its containers and multiplies severity by exposure taken from observed traffic and placement: reachable from the edge, talks to the internet, bypasses the egress proxy, unmonitored, contacted a malicious host. CVEs on CISA's Known Exploited Vulnerabilities list weigh most. An exploited CVE on an exposed container is a critical event; a critical CVE on an exposed container is high.

**Consequences.** The scanner needs the vulnerability database from the internet and image access (docker.sock read-only mount), so it runs on the host, by hand or on a schedule, never as a long-running service inside the platform. Reports are point-in-time: rescan after image updates.
