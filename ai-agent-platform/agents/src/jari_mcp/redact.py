"""Outbound redaction: last line of defence before text leaves the laptop (Signal, WhatsApp).
Masks identifiers that must never travel over an external channel."""
import re

PATTERNS = {
    "iban": r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b",
    "card": r"\b(?:\d[ -]?){13,19}\b",
    "fi_hetu": r"\b\d{6}[-+AaBCDEFYXWVU]\d{3}[0-9A-Ya-y]\b",
    "br_cpf": r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b",
    "email": r"[\w.+-]+@[\w-]+\.[\w.-]+",
}


def redact(text: str) -> tuple[str, dict]:
    """Return (masked_text, counts per pattern)."""
    counts = {}
    for name, pat in PATTERNS.items():
        text, n = re.subn(pat, f"[{name} removed]", text)
        if n:
            counts[name] = n
    return text, counts
