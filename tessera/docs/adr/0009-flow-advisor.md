# ADR-0009: "Should this be allowed?": catalog first, AI as advice

**Status:** Accepted

**Context.** Deciding whether a flow is legitimate needs evidence: what the software is designed to do. Looking it up on the internet at decision time would give Tessera internet access, and an LLM's answer without evidence is a guess.

**Decision.**
1. **Service catalog** (`catalog.yaml`, editable like the rules): known flows with verdict (expected, conditional, unexpected), the reason, a caution, and links to vendor documentation, each with the date it was checked. The most specific matching entry wins.
2. **Behaviour fingerprint** for unidentified sources: similarity of its peers and ports to each known role.
3. **Local AI (optional)**: the local Ollama model receives only the flow facts and the catalog text, returns at most a short opinion, cannot add links, and is labelled advisory.
4. **Allow** writes exactly one role-based rule, previewed, with the reason as a comment. `*`, unidentified containers and traffic-derived tags cannot be used; a flow the catalog marks unexpected needs an extra confirmation.

**Consequences.** Decisions cite documentation that a reviewer can open. The catalog needs maintenance when software changes; the check date shows its age. The AI never decides and never sees anything beyond the facts it is given.
