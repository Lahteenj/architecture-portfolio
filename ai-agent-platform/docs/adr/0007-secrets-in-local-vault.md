# ADR-0007: Secrets in a local vault, loaded in memory only when containers are created

**Status:** Accepted (step 1 of 2; Azure Key Vault is step 2)

## Context
Secrets (UI session key, MCP gateway token, chat bot token) lived in a git-ignored `.env` file. Git-ignored is not protected: the file is readable by any process running as the user, by backup tools, and by any assistant or script given access to the folder. During setup a bot token was pasted into a chat and then into a shell command, which put it into the shell history file as well.

## Options considered
1. Keep `.env`, rely on `.gitignore`.
2. Local encrypted vault (PowerShell SecretManagement + SecretStore), unlocked by password.
3. Azure Key Vault, read at start with the owner's interactive sign-in.
4. Compose file-mounted secrets.

## Decision
Option 2 now, option 3 next.
- Secrets live in the SecretStore vault `jari-stack`, encrypted on disk, bound to the Windows account, unlocked with a password (15-minute unlock).
- `scripts/stack.ps1` is the only way to create or recreate containers: it reads the secrets into its own process environment, runs `docker compose`, and removes them. A plain `docker compose up` fails on purpose.
- `scripts/secrets.ps1 set <NAME>` reads new values from a hidden prompt, so rotation never puts a secret on a command line or in shell history.
- Anything that must work without a human does not need the vault: container restart after reboot (`restart: unless-stopped`), `docker start/stop`, the kill switch, the MCP server and agent launchers.

## Consequences
- No secret in any file a folder-level tool can read, and none in git.
- Creating containers now needs a human who knows the vault password. That friction is deliberate: it sits on the one operation that changes what runs.
- Residual: values are visible in a running container's environment to anyone with Docker access (`docker inspect`). Docker access already equals administrator on the host, so this is accepted; file-mounted secrets remove it later.
- No independent access log of who read which secret. Azure Key Vault adds that.
