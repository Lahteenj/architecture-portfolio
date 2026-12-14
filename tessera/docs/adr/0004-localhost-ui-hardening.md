# ADR-0004: Harden the localhost UI against the browser

**Status:** Accepted

**Context.** "Only on localhost" is not a security boundary against the user's own browser. Any web page can send requests to `127.0.0.1:8088` (cross-site requests) and, via DNS rebinding, can even read the responses. Several MCP and developer tools have been hit this way.

**Decision.**
- Allowlist the `Host` header (`localhost:8088`, `127.0.0.1:8088`). Anything else gets 421, which defeats DNS rebinding.
- Every state-changing request must carry `X-Tessera-Request: 1`. Setting a custom header cross-origin needs a CORS preflight, and Tessera answers every preflight with 403. Origin, when present, must match.
- Strict Content-Security-Policy: scripts only from self, no framing, no form posts.
- All log-derived text is HTML-escaped before rendering.

**Consequences.** It needs no login while still resisting the common browser attacks. A login can be added later if the UI is exposed beyond the local machine.
