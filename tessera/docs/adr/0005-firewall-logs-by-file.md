# ADR-0005: Palo Alto logs by file drop, not a live syslog listener

**Status:** Accepted

**Context.** The perimeter firewall's traffic and threat logs belong in the same view as container flows. A syslog receiver on the laptop would have to listen on the home LAN, an inbound port on a workstation, and an unauthenticated one at that (classic syslog over UDP).

**Decision.** Tessera reads PAN-OS logs from a read-only folder: CSV exports from the web UI, or syslog files written by a collector you choose. Both formats are parsed, with header names or the default PAN-OS 10/11 field positions.

**Consequences.** No new listening port. Logs are not live; the export is manual or via a separate collector. A dedicated collector (TLS syslog, its own host or container, its own zone) is on the roadmap.
