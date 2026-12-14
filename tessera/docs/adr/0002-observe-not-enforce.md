# ADR-0002: Observe and recommend; do not enforce

**Status:** Accepted

**Context.** Micro-segmentation products usually enforce: they push host firewall rules or network policies. Enforcement from a tool that also auto-tags from traffic is risky: a learning mistake becomes an outage, and the tool needs write access to the network.

**Decision.** Tessera is observe-only. Policy is tag-to-tag allow rules evaluated against observed flows: allowed, violation, unknown. It proposes a baseline from observed traffic, labelled as a proposal to review. It holds no credentials that can change anything.

**Consequences.** Containment today comes from the platform's network design (internal networks, one egress proxy). Tessera shows whether reality matches the intent. Enforcement, when added, will be a separate component that turns a reviewed policy into rules, with its own approval step.
