#!/usr/bin/env python3
"""Pre-publish leak check. Run before every push to a public repo:

    python tools/leak_check.py            # scans the repo, exit 1 if anything is found

Finds: API tokens (Telegram, GitHub, AWS, Azure storage, Slack, OpenAI/Anthropic style keys),
private keys, password assignments, real-looking GUIDs (Azure tenant/subscription ids), e-mail
addresses, public IPv4 addresses outside documentation ranges, and your own deny-list terms.

Deny-list: put one term per line in .leakcheck-terms (git-ignored), e.g. your home hostname,
employer, customer names, street address, phone number. The file itself is never committed.
Allow a line on purpose by adding the comment `leak-check: ignore` on it.
"""
import ipaddress
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "__pycache__", ".venv", "node_modules"}
SKIP_FILES = {".leakcheck-terms"}
TEXT_SUFFIX = {".py", ".md", ".yaml", ".yml", ".json", ".toml", ".txt", ".conf", ".ps1", ".cmd", ".sh",
               ".xml", ".bicep", ".tf", ".tfvars", ".env", ".example", ".cfg", ".ini", "", ".csv", ".j2",
               ".ts", ".js", ".mjs", ".html", ".css", ".jsonc", ".vars"}

PATTERNS = {
    "telegram-token": r"\b\d{8,10}:[A-Za-z0-9_-]{30,}",
    "github-token": r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
    "aws-key": r"\bAKIA[0-9A-Z]{16}\b",
    "slack-token": r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b",
    "llm-api-key": r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b",
    "azure-storage-key": r"AccountKey=[A-Za-z0-9+/=]{40,}",
    "private-key": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    "password-assignment": r"(?i)\b(?:password|passwd|secret|api[_-]?key|token)\b\s*[:=]\s*[\"']?(?!\$|<|REDACTED|changeme|example|os\.|getenv|environ|New-|Get-|Read-|\s*$)[^\s\"'#]{6,}",
    "guid": r"\b(?!00000000-0000-0000-0000-)[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
    "email": r"\b[A-Za-z0-9._%+-]+@(?!example\.(?:com|org|net)\b|users\.noreply\.github\.com\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
}
# In JS/TS a type annotation or a call on the right-hand side is code, not a secret. Quoted literals still hit.
CODE_SUFFIX = {".ts", ".js", ".mjs"}
CODE_VALUE = re.compile(r"(?i)\b(?:password|passwd|secret|api[_-]?key|token)\b\s*[:=]\s*"
                        r"(?:string|number|boolean|unknown|[A-Za-z_$][\w$]*(?:\.[\w$]+)*\s*(?:[(),;?]|!==|===|$))")
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "100.64.0.0/10")]
# Well-known public anycast resolvers: used as probe targets, they identify nobody.
WELL_KNOWN = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112"}


def public_ip(s: str) -> bool:
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    if ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_reserved or ip.is_link_local:
        return False
    if str(ip).startswith("255.") or str(ip) in WELL_KNOWN or any(ip in n for n in DOC_NETS):
        return False
    return True


def main() -> int:
    terms_file = ROOT / ".leakcheck-terms"
    terms = [t.strip() for t in terms_file.read_text().splitlines()
             if t.strip() and not t.startswith("#")] if terms_file.exists() else []
    compiled = {k: re.compile(v) for k, v in PATTERNS.items()}
    findings = 0
    for f in sorted(ROOT.rglob("*")):
        if not f.is_file() or f.name in SKIP_FILES or any(p in SKIP_DIRS for p in f.parts):
            continue
        if f.suffix.lower() not in TEXT_SUFFIX and f.name not in (".env",):
            continue
        rel = f.relative_to(ROOT)
        if f.name == ".env":
            print(f"{rel}: .env file present - must never be committed")
            findings += 1
        try:
            lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for no, line in enumerate(lines, 1):
            if "leak-check: ignore" in line:
                continue
            hits = [k for k, rx in compiled.items() if rx.search(line)
                    and not (k == "password-assignment" and f.suffix in CODE_SUFFIX and CODE_VALUE.search(line))]
            hits += [f"public-ip {m}" for m in IPV4.findall(line) if public_ip(m)]
            hits += [f"term '{t}'" for t in terms if t.lower() in line.lower()]
            for h in hits:
                findings += 1
                print(f"{rel}:{no}: {h}: {line.strip()[:120]}")
    print(f"\n{findings} finding(s)" + ("" if terms else "  (no .leakcheck-terms file: add your personal deny-list)"))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
