"""Azure workloads from an inventory export (read-only, no credentials inside Tessera).

scripts/export-azure.ps1 runs `az` with YOUR login (a Reader role is enough) and writes:
  azure-vms.json         az vm list -d            (names, power state, private/public IPs, size, OS)
  azure-resources.json   az resource list         (AKS, App Service, Container Apps, ...)
into the inventory folder, which Tessera mounts read-only. The folder is git-ignored: it contains
subscription and tenant ids.
"""
import json
from pathlib import Path

WORKLOAD_TYPES = {
    "microsoft.compute/virtualmachines": "VM",
    "microsoft.containerservice/managedclusters": "AKS cluster",
    "microsoft.web/sites": "App Service",
    "microsoft.app/containerapps": "Container App",
    "microsoft.containerinstance/containergroups": "Container Instance",
    "microsoft.sql/servers": "SQL server",
    "microsoft.compute/virtualmachinescalesets": "VM scale set",
}


def _load(f: Path) -> list:
    try:
        data = json.loads(f.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return []
    return data if isinstance(data, list) else data.get("data", []) if isinstance(data, dict) else []


def _ips(v) -> list[str]:
    if isinstance(v, list):
        return [str(x) for x in v if x]
    return [x.strip() for x in str(v or "").split(",") if x.strip()]


def read_inventory(inv_dir: Path) -> list[dict]:
    out: dict[str, dict] = {}
    if not inv_dir.is_dir():
        return []
    for f in sorted(inv_dir.glob("azure-resources*.json")):
        for r in _load(f):
            t = str(r.get("type", "")).lower()
            if t in WORKLOAD_TYPES and r.get("id"):
                out[r["id"].lower()] = {"id": r["id"], "name": r.get("name", ""), "type": WORKLOAD_TYPES[t],
                                        "group": r.get("resourceGroup", ""), "location": r.get("location", ""),
                                        "tags": r.get("tags") or {}, "private_ips": [], "public_ips": [],
                                        "state": "", "size": "", "os": ""}
    for f in sorted(inv_dir.glob("azure-vms*.json")):
        for v in _load(f):
            if not v.get("id"):
                continue
            w = out.setdefault(v["id"].lower(), {"id": v["id"], "type": "VM", "tags": {}})
            w.update(name=v.get("name", ""), group=v.get("resourceGroup", ""), location=v.get("location", ""),
                     tags=v.get("tags") or w.get("tags") or {}, private_ips=_ips(v.get("privateIps")),
                     public_ips=_ips(v.get("publicIps")), state=v.get("powerState", ""),
                     size=(v.get("hardwareProfile") or {}).get("vmSize", ""),
                     os=((v.get("storageProfile") or {}).get("osDisk") or {}).get("osType", ""))
    return sorted(out.values(), key=lambda w: (w["type"], w["name"]))
