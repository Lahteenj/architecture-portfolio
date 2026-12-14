"""Security / SOC / GDPR helpers. Local, read-only, allow-listed paths only."""
import hashlib
import json
import re
from collections import Counter

from jari_mcp.config import safe_path

# Personal-data patterns relevant to Finland, Brazil and the EU.
PII_PATTERNS = {
    "email": r"[\w.+-]+@[\w-]+\.[\w.-]+",
    "fi_hetu": r"\b\d{6}[-+AaBCDEFYXWVU]\d{3}[0-9A-Ya-y]\b",
    "br_cpf": r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b",
    "iban": r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}\b",
    "phone_intl": r"\+\d{2,3}[ \d]{7,14}",
    "ipv4": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
}


def register(mcp):
    @mcp.tool()
    def hash_file(path: str) -> str:
        """SHA-256 of a file (for threat-intel lookups / integrity checks)."""
        h = hashlib.sha256()
        with open(safe_path(path), "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()

    @mcp.tool()
    def scan_for_personal_data(path: str) -> str:
        """GDPR / LGPD check: count personal-data patterns (email, Finnish HETU,
        Brazilian CPF, IBAN, phone, IP) in a text file. Returns counts + masked samples."""
        text = safe_path(path).read_text(errors="ignore")
        report = {}
        for name, pat in PII_PATTERNS.items():
            hits = re.findall(pat, text)
            if hits:
                report[name] = {"count": len(hits), "samples": [h[:3] + "***" for h in hits[:3]]}
        return json.dumps(report or {"result": "no patterns found"}, indent=2)

    @mcp.tool()
    def summarize_auth_log(path: str, top: int = 10) -> str:
        """Find failed-login sources in a Linux auth.log / sshd-style log."""
        text = safe_path(path).read_text(errors="ignore")
        ips = re.findall(r"Failed password .* from (\d+\.\d+\.\d+\.\d+)", text)
        return json.dumps({"failed_logins": len(ips), "top_sources": Counter(ips).most_common(top)}, indent=2)
