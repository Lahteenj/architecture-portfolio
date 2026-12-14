"""Central config + guardrails. Everything is read from environment variables
so no secrets live in code (set them in the Claude Desktop config 'env' block)."""
import os
from pathlib import Path

from mcp.server.mcpserver.exceptions import ToolError

# Folders the server may read. Anything outside is refused (least privilege).
ALLOWED_DIRS = [
    Path(p).expanduser().resolve()
    for p in os.environ.get("JARI_MCP_ALLOWED_DIRS", str(Path.home() / "mcp-data")).split(os.pathsep)
    if p
]
FINANCE_DIR = Path(os.environ.get("JARI_MCP_FINANCE_DIR", str(Path.home() / "mcp-data" / "finance"))).expanduser()
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
DEFAULT_MODEL = os.environ.get("JARI_MCP_MODEL", "gpt-oss:20b")

# Which tool modules this server instance exposes (least privilege per agent domain).
#   all | security | platform | finance | research | assurance
MCP_PROFILE = os.environ.get("JARI_MCP_PROFILE", "all")

# jari-stack logs (Zeek + Squid), mounted read-only, e.g. -v ...\jari-stack\logs:/logs:ro
LOGS_DIR = Path(os.environ.get("JARI_MCP_LOGS_DIR", "/logs"))
# Agent audit trail (JSONL). Agents append here; the assurance agent only reads it.
AUDIT_DIR = Path(os.environ.get("JARI_AUDIT_DIR", "/audit"))
# Kill switch: if this file exists, every agent stops before its next step.
KILL_SWITCH = Path(os.environ.get("JARI_KILL_SWITCH", str(AUDIT_DIR / "KILL")))


def safe_path(p: str) -> Path:
    """Resolve a user-supplied path and refuse it unless it sits inside ALLOWED_DIRS."""
    path = Path(p).expanduser().resolve()
    if not any(path == d or d in path.parents for d in ALLOWED_DIRS):
        raise ToolError(f"Access denied: {path} is outside allowed folders: {[str(d) for d in ALLOWED_DIRS]}")
    return path
