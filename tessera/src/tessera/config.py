"""All settings from environment variables. Tessera is read-only towards the platform it watches."""
import os
from pathlib import Path

DOCKER_URL = os.environ.get("TESSERA_DOCKER_URL", "http://docker-ro:2375")   # read-only socket proxy
LOGS_DIR = Path(os.environ.get("TESSERA_LOGS_DIR", "/logs"))                 # jari-stack logs, mounted :ro
PANOS_DIR = Path(os.environ.get("TESSERA_PANOS_DIR", "/panos"))              # Palo Alto exports, mounted :ro
INTEL_DIR = Path(os.environ.get("TESSERA_INTEL_DIR", "/intel"))                # threat feeds, written by tessera-intel
INVENTORY_DIR = Path(os.environ.get("TESSERA_INVENTORY_DIR", "/inventory"))  # Azure exports, mounted :ro
SCANS_DIR = Path(os.environ.get("TESSERA_SCANS_DIR", "/scans"))              # Trivy reports, mounted :ro
CONFIG_DIR = Path(os.environ.get("TESSERA_CONFIG_DIR", "/config"))           # tag rules + policy (editable)
DATA_DIR = Path(os.environ.get("TESSERA_DATA_DIR", "/data"))                 # IP history cache
WINDOW_HOURS = int(os.environ.get("TESSERA_WINDOW_HOURS", "24"))
POLL_SECONDS = int(os.environ.get("TESSERA_POLL_SECONDS", "30"))
# Host headers the UI answers to (DNS-rebinding protection). Comma separated.
ALLOWED_HOSTS = {h.strip().lower() for h in
                 os.environ.get("TESSERA_ALLOWED_HOSTS", "localhost:8088,127.0.0.1:8088").split(",") if h.strip()}
# Extra addresses that mean "the Docker host" (Docker Desktop NATs host traffic from the first address
# of a network's ip_range, e.g. 172.30.20.128). Each network's IPAM gateway is always included.
HOST_IPS = {h.strip() for h in os.environ.get("TESSERA_HOST_IPS", "").split(",") if h.strip()}
# Local model for the optional "Ask local AI" explanation (jari-stack Ollama on ai-core). "" disables it.
OLLAMA_URL = os.environ.get("TESSERA_OLLAMA_URL", "http://ollama:11434")
OLLAMA_MODEL = os.environ.get("TESSERA_OLLAMA_MODEL", "gpt-oss:20b")
# The Docker host's own LAN address (as the firewall sees it), so its firewall traffic joins the "host" node.
HOST_LAN_IP = os.environ.get("TESSERA_HOST_LAN_IP", "").strip()
TRACES_DIR = Path(os.environ.get("TESSERA_TRACES_DIR", "/traces"))              # path probe output (WSL), mounted :ro
TARGETS_DIR = Path(os.environ.get("TESSERA_TARGETS_DIR", "/targets"))           # probe targets, edited in the Paths tab (rw)
