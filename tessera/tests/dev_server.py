"""Run Tessera locally against fixture inventory + any log folder (no Docker needed).
   TESSERA_LOGS_DIR=... TESSERA_PANOS_DIR=... python tests/dev_server.py"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
os.environ.setdefault("TESSERA_ALLOWED_HOSTS", "localhost:8088,127.0.0.1:8088")
from tessera import app as tapp  # noqa: E402
from tessera.inventory import Inventory  # noqa: E402

FIX = Path(__file__).parent / "fixtures"


async def no_refresh(self):
    return None


async def no_events(self):
    return None

Inventory.refresh = no_refresh
Inventory.watch_events = no_events
tapp.inv.apply(json.loads((FIX / "containers.json").read_text()), json.loads((FIX / "networks.json").read_text()))
for ip, name in json.loads(os.environ.get("TESSERA_DEV_HISTORY", "{}")).items():
    tapp.inv.ip_history[ip] = {"name": name, "image": "jari-mcp:latest", "last_seen": 9e9, "network": "ai-core"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(tapp.app, host="127.0.0.1", port=8088, log_level="warning")
