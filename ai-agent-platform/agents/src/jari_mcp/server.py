"""Entry point (MCP Python SDK 2.x). One MCPServer; each domain lives in its own
module and registers its tools here. JARI_MCP_PROFILE decides which domains this
instance exposes, so each agent only ever sees its own tools (least privilege)."""
import logging
import os
import sys

from mcp.server.mcpserver import MCPServer

from jari_mcp.config import MCP_PROFILE
from jari_mcp.tools import system, local_ai, security, network, platform, assurance
# Private deployment also has finance/portfolio/car modules; they are not published.

# stdio servers must never print to stdout (it carries the protocol) -> log to stderr.
logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(asctime)s %(name)s %(message)s")

PROFILES = {
    "all":       (system, local_ai, security, network, platform, assurance),
    "security":  (security, network),
    "platform":  (system, platform),
    "research":  (local_ai,),
    "assurance": (assurance,),
}

if MCP_PROFILE not in PROFILES:
    sys.exit(f"Unknown JARI_MCP_PROFILE '{MCP_PROFILE}'. Use one of: {', '.join(PROFILES)}")

mcp = MCPServer(
    "jari-mcp",
    version="0.5.1",
    instructions="Jari's personal hub: local GPU AI (private), system/GPU and platform status, "
                 "network sessions and egress, security & GDPR/LGPD checks, "
                 f"agent audit review. Profile: {MCP_PROFILE}.",
)

for module in PROFILES[MCP_PROFILE]:
    module.register(mcp)


def main() -> None:
    transport = os.environ.get("JARI_MCP_TRANSPORT", "stdio")
    if transport == "stdio":
        # Claude Desktop starts the process/container per session.
        mcp.run("stdio")
    else:
        # Long-running service (Docker Compose profile "http") at /mcp.
        # In SDK 2.x host/port are run() options, not constructor arguments.
        mcp.run(
            "streamable-http",
            host=os.environ.get("JARI_MCP_HOST", "127.0.0.1"),
            port=int(os.environ.get("JARI_MCP_PORT", "8000")),
        )


if __name__ == "__main__":
    main()
