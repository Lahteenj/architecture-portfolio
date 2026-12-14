# ADR-0006: Local models only for agents with tools

**Status:** Accepted

## Context
Agents read network sessions, logs and personal financial data. Sending prompts or tool results to a hosted model would move that data outside the owner's control. Some locally available models are "abliterated" (safety training removed).

## Decision
All agents use a local model through Ollama on the workstation GPU (`gpt-oss:20b` by default). `OLLAMA_NO_CLOUD` is set. Abliterated models are never given tools.

## Consequences
- No prompt, tool output or answer leaves the machine except the final reply on the user's chosen channel.
- Planning quality is lower than frontier hosted models, which is why the architecture leans on narrow specialists, short tool lists and deterministic controls rather than on model judgement.
- A hosted model can still act as an MCP *host* (Claude Desktop) for non-confidential profiles; that is a per-profile decision, not a default.
