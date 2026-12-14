"""Container and network inventory from the Docker Engine API, through a READ-ONLY socket proxy.

Tessera never mounts docker.sock itself: a socket proxy that allows only GET on /containers and
/networks sits on a private network that nothing else joins. Even a compromised Tessera cannot
start, stop or exec into a container.

Containers come and go (one-off agent runs get dynamic IPs). Every IP ever seen is remembered with
the container that held it, so a flow from an exited container still gets a name.
"""
import asyncio
import ipaddress
import json
import time

import httpx

from tessera.config import DATA_DIR, DOCKER_URL, HOST_IPS
from tessera.onboarding import WorkloadHistory

CACHE_FILE = DATA_DIR / "ip-history.json"
CACHE_DAYS = 7


class Inventory:
    def __init__(self) -> None:
        self.containers: list[dict] = []
        self.networks: list[dict] = []
        self.ip_history: dict[str, dict] = self._load()
        self.history = WorkloadHistory(DATA_DIR)
        self.ok = False
        self.error = ""
        self.updated = 0.0

    @staticmethod
    def _load() -> dict:
        try:
            return json.loads(CACHE_FILE.read_text())
        except (OSError, ValueError):
            return {}

    def _save(self) -> None:
        cutoff = time.time() - CACHE_DAYS * 86400
        self.ip_history = {ip: v for ip, v in self.ip_history.items() if v.get("last_seen", 0) >= cutoff}
        try:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            CACHE_FILE.write_text(json.dumps(self.ip_history))
        except OSError:
            pass

    async def refresh(self) -> None:
        try:
            async with httpx.AsyncClient(base_url=DOCKER_URL, timeout=10, trust_env=False) as c:
                cs = (await c.get("/containers/json", params={"all": "1"})).raise_for_status().json()
                ns = (await c.get("/networks")).raise_for_status().json()
                for ct in cs:
                    # After an image is rebuilt, old containers report "sha256:..."; inspect keeps the name.
                    if str(ct.get("Image", "")).startswith("sha256:"):
                        try:
                            info = (await c.get(f"/containers/{ct['Id']}/json")).raise_for_status().json()
                            ct["Image"] = (info.get("Config") or {}).get("Image") or ct["Image"]
                        except (httpx.HTTPError, ValueError, KeyError):
                            pass
        except (httpx.HTTPError, ValueError) as e:
            self.ok, self.error = False, f"Docker API not reachable: {type(e).__name__}"
            return
        self.apply(cs, ns)

    async def watch_events(self) -> None:
        """Short-lived containers (one-off agent runs) can start and exit between two polls.
        Docker events tell us the moment one starts; we inspect it and remember its IPs."""
        flt = json.dumps({"type": ["container"], "event": ["start"]})
        while True:
            try:
                async with httpx.AsyncClient(base_url=DOCKER_URL, timeout=None, trust_env=False) as c:
                    async with c.stream("GET", "/events", params={"filters": flt}) as r:
                        async for line in r.aiter_lines():
                            try:
                                cid = json.loads(line).get("id", "")
                            except ValueError:
                                continue
                            if cid:
                                await self._remember(c, cid)
            except httpx.HTTPError:
                pass
            await asyncio.sleep(5)

    async def _remember(self, c: httpx.AsyncClient, cid: str) -> None:
        try:
            info = (await c.get(f"/containers/{cid}/json")).raise_for_status().json()
        except (httpx.HTTPError, ValueError):
            return
        name = str(info.get("Name", "")).lstrip("/")
        image = (info.get("Config") or {}).get("Image", "")
        nets = {k: (v or {}).get("IPAddress", "") for k, v in ((info.get("NetworkSettings") or {}).get("Networks") or {}).items()}
        self.history.observe([{"name": name, "image": image, "labels": (info.get("Config") or {}).get("Labels") or {},
                               "networks": nets}])
        for nname, net in ((info.get("NetworkSettings") or {}).get("Networks") or {}).items():
            ip = (net or {}).get("IPAddress")
            if ip:
                lab = ((info.get("Config") or {}).get("Labels") or {}).get("tessera.name", "")
                self.ip_history[ip] = {"name": name, "image": image, "last_seen": time.time(), "network": nname,
                                       **({"labels": {"tessera.name": lab}} if lab else {})}
        self._save()

    def apply(self, cs: list[dict], ns: list[dict]) -> None:
        """Normalise Docker API JSON (separate from refresh() so tests can feed fixtures)."""
        now = time.time()
        self.networks = []
        for n in ns:
            cfg = (n.get("IPAM") or {}).get("Config") or []
            subnets = [c.get("Subnet") for c in cfg if c.get("Subnet")]
            gateways = [c.get("Gateway") for c in cfg if c.get("Gateway")]
            if not subnets or n.get("Name") in ("none", "host"):
                continue
            self.networks.append({"name": n["Name"], "internal": bool(n.get("Internal")), "subnets": subnets,
                                  "gateways": gateways, "driver": n.get("Driver", "")})
        self.containers = []
        for c in cs:
            name = (c.get("Names") or ["/?"])[0].lstrip("/")
            nets = {}
            for nname, info in ((c.get("NetworkSettings") or {}).get("Networks") or {}).items():
                ip = info.get("IPAddress") or ""
                nets[nname] = ip
                if ip:
                    lab = (c.get("Labels") or {}).get("tessera.name", "")
                    self.ip_history[ip] = {"name": name, "image": c.get("Image", ""), "last_seen": now,
                                           "network": nname, **({"labels": {"tessera.name": lab}} if lab else {})}
            labels = c.get("Labels") or {}
            self.containers.append({
                "id": c.get("Id", "")[:12], "name": name, "image": c.get("Image", ""),
                "state": c.get("State", ""), "status": c.get("Status", ""), "labels": labels,
                "networks": nets, "ports": [p for p in c.get("Ports") or [] if p.get("PublicPort")],
                "project": labels.get("com.docker.compose.project", ""),
                "service": labels.get("com.docker.compose.service", ""),
            })
        self.ok, self.error, self.updated = True, "", now
        self.history.observe(self.containers)
        self._save()

    def network_of(self, ip: str) -> dict | None:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for n in self.networks:
            for s in n["subnets"]:
                try:
                    if a in ipaddress.ip_network(s, strict=False):
                        return n
                except ValueError:
                    continue
        return None

    def gateway_ips(self) -> set[str]:
        """Addresses that mean the Docker host / VM: IPAM gateways, the .1 of each subnet, TESSERA_HOST_IPS."""
        out = set(HOST_IPS)
        for n in self.networks:
            out.update(n.get("gateways", []))
            for s in n["subnets"]:
                try:
                    out.add(str(next(ipaddress.ip_network(s, strict=False).hosts())))
                except (ValueError, StopIteration):
                    pass
        return out
