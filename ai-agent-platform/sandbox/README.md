# Untrusted-agent sandbox

Some agents are built to be dangerous: this one is a stock LangChain agent whose tools run **any shell
command and any Python code** the model asks for. Instead of trusting the model, the container is the boundary.

| Control | How |
|---|---|
| Own zone | `ai-sandbox` (172.30.40.0/24, `internal: true`): no route out; the only other member is Ollama |
| Watched | its own Zeek sensor (`zeek-sandbox`) and the segmentation map (Tessera, separate private project) |
| Least privilege | non-root (uid 10001), read-only filesystem, no Linux capabilities, `no-new-privileges` |
| Bounded | 512 MB memory, 128 processes, 30 s per shell command, 64 MB scratch that vanishes on exit |
| Nothing to steal | no host folders mounted; dependencies baked in at build time, no `pip install` at runtime |
| Local model | aligned model only (`gpt-oss:20b`), never the uncensored one, never a cloud API |

```powershell
docker compose build                                   # once, needs internet
docker compose run --rm claw-agent "your task"
Get-Content -Raw verify-sandbox.sh | docker compose run --rm -T --entrypoint sh claw-agent -s
```

## Verify the boundary without asking the model

Asked to describe its own environment, the agent reported *"user agent (UID 0)"*: root. The direct check says
otherwise. **An agent's account of its own sandbox is not evidence.** `verify-sandbox.sh` tests the boundary
with plain commands:

```
1 user:        uid=10001(agent) gid=10001(agent) groups=10001(agent)
2 code dir:    read-only (good)
3 /work:       writable scratch (good)
4 internet:    blocked: URLError  (good)
5 LAN llama:   blocked: URLError  (good)
6 open-webui:  blocked: URLError  (good)
7 ollama:      reachable  (good)
```

Run it after every change to the agent or its compose file. See [ADR-0009](../docs/adr/0009-untrusted-agent-sandbox.md).
