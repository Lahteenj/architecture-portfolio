# ADR-0008: Every workload is onboarded once by a human

**Status:** Accepted

**Context.** Segmentation decays when new things appear quietly: a test container on a default network, a VM someone spun up, a NAS on the LAN. Tagging and policy only help if someone has looked at what a workload is, who owns it and why it exists.

**Decision.** Tessera keeps a registry of approved and rejected workloads (`/config/workloads.yaml`), independent of where they run:
- container: `compose:<project>/<service>`, or `image:<repository>` for one-off runs with Docker's random names (an agent image is approved once, not every run)
- on-prem: `host:<ip>`, discovered from firewall logs, named from firewall address objects
- Azure: `azure:<resource id>`, from an `az` export taken with a Reader role

Anything not in the registry is **pending** and raises a medium event. Approving records owner, role and purpose; the role becomes an `approved` tag, which outranks automatic tags and can be used in policy. Approval can also add role-based rules for the workload's observed flows, each shown with its catalog verdict. A rejected workload that keeps running raises a high event. The first run offers one explicit "approve everything as the baseline" step instead of flooding the queue.

**Consequences.** Ownership and purpose exist for every workload: the questions an auditor asks first. Tessera still does not block; rejection shows the command to act. Identity for on-prem hosts is IP-based and weaker than container or Azure identity; DHCP changes show up as new hosts to review.
