# ADR-0009: Untrusted agents run in a sealed zone, and the boundary is verified without the model

**Status:** accepted · 2026-12-13

## Context
Not every agent on the platform is ours. A stock LangChain agent with `shell` and `python` tools ran on its
own Compose network with a route to the internet, as root, installing packages at every start, invisible to
the network sensors. Governing its prompts is pointless: the tools exist to run arbitrary code.

## Decision
* A fourth zone, `ai-sandbox` (`internal: true`, 172.30.40.0/24), with its own Zeek sensor. Ollama is
  attached to it, as the only service the sandbox can reach.
* The container is the boundary: non-root, read-only root filesystem, no capabilities, `no-new-privileges`,
  memory and process limits, a small tmpfs as the only writable place, no host mounts, dependencies baked
  in at build time, the aligned local model only.
* Not on `ai-core`: a shell-capable agent next to the UI, the workflow engine and the tool gateway would
  turn one prompt injection into lateral movement.
* `verify-sandbox.sh` checks the boundary with plain commands (uid, writable paths, internet, LAN, a
  neighbour service, the one allowed service), never by asking the agent.

## Consequences
* The agent's first self-report claimed it ran as root; the direct check showed uid 10001. Self-reports are
  kept as a lesson in the README, and the eval mindset applies to boundaries too: test behaviour, not words.
* The segmentation map shows the zone and flags the agent's first flow to Ollama until it is approved, so
  any other flow from the sandbox stands out.
* Inbound from the sandbox to Ollama is still a model-level risk (prompt-driven load); accepted for a lab,
  rate limiting at the model is the next step if the agent is ever exposed to untrusted input.
