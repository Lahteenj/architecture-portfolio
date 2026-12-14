"""Trivy image scan reports (JSON), written by scripts/scan-images.ps1 into a read-only folder.

The scanner runs on the host, outside Tessera: it needs the vulnerability database from the internet
and image access through Docker. Tessera only reads the reports and adds what the scanner cannot
know: which vulnerable container is actually exposed by its traffic.
"""
import json
from pathlib import Path

SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


def read_reports(scans_dir: Path) -> dict[str, dict]:
    """image name -> {scanned, vulns: [...], counts: {...}}"""
    out: dict[str, dict] = {}
    if not scans_dir.is_dir():
        return out
    for f in sorted(scans_dir.glob("*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        image = str(data.get("ArtifactName", ""))
        if not image:
            continue
        seen, vulns = set(), []
        for res in data.get("Results") or []:
            for v in res.get("Vulnerabilities") or []:
                key = (v.get("VulnerabilityID"), v.get("PkgName"))
                if key in seen:
                    continue
                seen.add(key)
                vulns.append({"id": v.get("VulnerabilityID", ""), "pkg": v.get("PkgName", ""),
                              "installed": v.get("InstalledVersion", ""), "fixed": v.get("FixedVersion", ""),
                              "severity": str(v.get("Severity", "UNKNOWN")).upper(),
                              "title": (v.get("Title") or "")[:160], "target": res.get("Target", "")})
        vulns.sort(key=lambda v: (-SEV_ORDER.get(v["severity"], 0), v["id"]))
        counts = {s: sum(1 for v in vulns if v["severity"] == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
        out[image] = {"scanned": data.get("CreatedAt", "") or f.stat().st_mtime, "vulns": vulns, "counts": counts,
                      "fixable": sum(1 for v in vulns if v["fixed"])}
    return out


def for_image(reports: dict[str, dict], image: str) -> dict | None:
    if image in reports:
        return reports[image]
    if ":" not in image.rsplit("/", 1)[-1] and f"{image}:latest" in reports:
        return reports[f"{image}:latest"]
    return None
