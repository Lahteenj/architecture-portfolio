# ADR-0006: Threat intelligence through a separate updater; the viewer stays offline

**Status:** Accepted

**Context.** Matching traffic against known-malicious domains and IPs needs fresh public feeds, which means internet access. Tessera reads every log on the platform; giving it a route out would turn the most informed component into the best exfiltration path.

**Decision.** A separate container, `tessera-intel`, runs the same image with a different entrypoint. It is the only Tessera component allowed out, and only through the jari-stack egress proxy to five allowlisted feed hosts (abuse.ch URLhaus, ThreatFox, Feodo Tracker; Spamhaus DROP; CISA KEV). It writes one JSON file to a volume that the viewer mounts read-only. A run where every feed fails never replaces good data.

**Matching.** Squid domains (exact and parent domains), external IPs seen by Zeek, and Palo Alto source/destination addresses are checked. RFC 1918, CGNAT, loopback and link-local are never matched. Any hit is a critical event and tags the container `malicious-contact` (source: intel). For proxied traffic the client is known from Squid; an IP hit on the proxy itself points to Squid for the client.

**Consequences.** Feeds are free and public, with no keys to manage. Detection is only as good as the feeds, and 6-hourly updates mean a gap of up to 6 hours. Commercial or private intel can be added as another file without giving the viewer network access.
