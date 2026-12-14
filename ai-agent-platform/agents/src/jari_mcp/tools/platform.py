"""Platform health for the platform agent: service reachability on ai-core, loaded models,
log freshness, kill-switch state and the agent register. Read-only: no docker socket needed."""
import asyncio
import json
import socket
import time

import httpx

from jari_mcp.config import KILL_SWITCH, LOGS_DIR, OLLAMA_URL
from jari_mcp import registry

HTTP_CHECKS = {
    "ollama": f"{OLLAMA_URL}/api/tags",
    "open-webui": "http://open-webui:8080/health",
    "n8n": "http://n8n:5678/healthz",
    "tool-gateway": "http://tool-gateway:8040/healthz",
    "signal-api": "http://signal-api:8080/v1/about",
}
TCP_CHECKS = {"egress-proxy": ("egress-proxy", 3128)}
# Started only with a compose profile. Absent from Docker DNS = deliberately not deployed, not a fault.
OPTIONAL = {"signal-api": "signal"}

ENVIRONMENT = ("Docker Compose stack 'jari-stack' on Docker Desktop (WSL2), Windows laptop. "
               "No systemd, no /etc config on the host. Changes are made by Jari via compose/.env.")


async def _deployed(host: str) -> bool:
    try:
        await asyncio.get_running_loop().getaddrinfo(host, None)
        return True
    except socket.gaierror:
        return False


async def _http(client: httpx.AsyncClient, name: str, url: str) -> tuple[str, str]:
    if name in OPTIONAL and not await _deployed(httpx.URL(url).host):
        return name, f"not enabled (compose profile '{OPTIONAL[name]}' off) - expected, not a fault"
    try:
        r = await client.get(url)
        return name, f"up (HTTP {r.status_code})"
    except httpx.HTTPError as e:
        return name, f"down ({type(e).__name__})"


async def _tcp(name: str, host: str, port: int) -> tuple[str, str]:
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(host, port), 3)
        w.close()
        return name, "up (tcp)"
    except (OSError, asyncio.TimeoutError) as e:
        return name, f"down ({type(e).__name__})"


def _age(path) -> str:
    if not path.exists():
        return "missing"
    mins = (time.time() - path.stat().st_mtime) / 60
    return f"{mins:.0f} min ago"


async def platform_snapshot() -> dict:
    async with httpx.AsyncClient(timeout=3, trust_env=False) as c:
        checks = await asyncio.gather(*[_http(c, n, u) for n, u in HTTP_CHECKS.items()],
                                      *[_tcp(n, h, p) for n, (h, p) in TCP_CHECKS.items()])
        loaded = []
        try:
            r = await c.get(f"{OLLAMA_URL}/api/ps")
            loaded = [{"model": m["name"], "vram_gb": round(m.get("size_vram", 0) / 1e9, 1),
                       "unloads_from_gpu_at": m.get("expires_at", "")[:19]} for m in r.json().get("models", [])]
        except (httpx.HTTPError, ValueError):
            pass
    logs = {f"zeek-{b}": _age(LOGS_DIR / "zeek" / b / "conn.log") for b in ("core", "edge", "egress", "sandbox")}
    logs["squid"] = _age(LOGS_DIR / "squid" / "access.log")
    size = sum(p.stat().st_size for p in LOGS_DIR.rglob("*") if p.is_file()) if LOGS_DIR.is_dir() else 0
    return {
        "services": dict(checks),
        "models_loaded": loaded or "none (GPU idle)",
        "log_last_write": logs,
        "logs_total_mb": round(size / 1e6, 1),
        "kill_switch": "ENGAGED - agents stopped" if KILL_SWITCH.exists() else "off",
        "agents_registered": len(registry.load_all()),
        "environment": ENVIRONMENT,
        "notes": ["unloads_from_gpu_at is Ollama's idle timeout (keep_alive); the model stays installed - normal.",
                  "zeek conn.log is written when sessions close; 'missing' right after rotation is normal."],
    }


def register(mcp):
    @mcp.tool()
    async def platform_status() -> str:
        """Health of the jari-stack platform: which services answer on ai-core, which model is
        loaded on the GPU, when Zeek/Squid last wrote logs, log disk use, kill-switch state."""
        return json.dumps(await platform_snapshot(), indent=1)

    @mcp.tool()
    def agent_inventory() -> str:
        """The agent register: every agent's role, owner, model, tools, data class and triggers."""
        return json.dumps([registry.public_view(s) for s in registry.load_all().values()], indent=1)
