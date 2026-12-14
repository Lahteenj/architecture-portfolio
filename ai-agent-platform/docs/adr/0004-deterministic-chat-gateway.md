# ADR-0004: The chat front door is deterministic code, not a model

**Status:** Accepted

## Context
A messaging channel (Telegram, Signal) exposes the agents to anyone who finds the bot. Access control, rate limiting and emergency stop must hold even against a message crafted to manipulate a model.

## Decision
A gateway in plain code sits between the channel and the manager agent:
- sender allowlist by numeric platform id (no phone numbers stored); unknown senders are refused and logged with a hashed id
- per-sender rate limit
- fixed commands handled without a model: `/help`, `/status`, `/digest`, `/audit`, `/stop`, `/resume`, plus `/whoami` in setup mode
- private chats only; group messages ignored
- outbound redaction on every reply
- Telegram uses long polling through the egress proxy, so no inbound port or webhook exists

## Consequences
- No prompt can bypass the allowlist or the kill switch, because no model is consulted for them.
- Setup is a two-step bootstrap: the bot only answers `/whoami` until an owner id is configured.
- Telegram is not end-to-end encrypted, so confidential agents are denied on that channel (see the finance entry in the register).
