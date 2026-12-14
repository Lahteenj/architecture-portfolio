"""Palo Alto Networks (PAN-OS) traffic and threat logs, from files dropped in a read-only folder.

Two formats are accepted:
  *.csv  export from the web UI (Monitor > Traffic / Threat > Export to CSV), with a header row
  *.log  syslog lines in the default PAN-OS CSV format (one record per line)

A live syslog listener is deliberately not included: it would open a port on the laptop to the home
network. Drop exported files instead, or forward syslog to a collector you control.

Syslog field positions follow the PAN-OS 10/11 default traffic and threat formats. Check them against
your PAN-OS version if values look shifted.
"""
import csv
import io
import re
from datetime import datetime, timedelta
from pathlib import Path

SYSLOG_START = re.compile(r"(?:^|[\s,])\d+,(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}),[^,]*,(TRAFFIC|THREAT),")
# 0-based positions in the default syslog CSV record (PAN-OS 10.x / 11.x)
SYS = {"time": 1, "type": 3, "subtype": 4, "src": 7, "dst": 8, "rule": 11, "app": 14,
       "from_zone": 16, "to_zone": 17, "sport": 24, "dport": 25, "proto": 29, "action": 30,
       "bytes": 31, "threat": 32, "severity": 34}
# header names in UI CSV exports (lower-cased), first match wins
HDR = {"time": ["receive time", "generate time", "time logged"], "type": ["type"],
       "subtype": ["threat/content type", "subtype"], "src": ["source address", "source"],
       "dst": ["destination address", "destination"], "rule": ["rule", "rule name"],
       "app": ["application"], "from_zone": ["source zone", "from zone"],
       "to_zone": ["destination zone", "to zone"], "dport": ["destination port", "to port"],
       "proto": ["ip protocol", "protocol"], "action": ["action"], "bytes": ["bytes"],
       "threat": ["threat/content name", "threat name", "name"], "severity": ["severity"]}


def _norm(rec: dict) -> dict | None:
    try:
        ts = datetime.strptime(rec.get("time", "")[:19], "%Y/%m/%d %H:%M:%S")
    except ValueError:
        return None
    typ = (rec.get("type") or "").upper() or ("THREAT" if rec.get("threat") else "TRAFFIC")
    try:
        dport = int(rec.get("dport") or 0)
    except ValueError:
        dport = 0
    try:
        nbytes = int(rec.get("bytes") or 0)
    except ValueError:
        nbytes = 0
    return {"ts": ts.timestamp(), "type": typ, "src": rec.get("src", ""), "dst": rec.get("dst", ""),
            "dport": dport, "app": rec.get("app", ""), "rule": rec.get("rule", ""),
            "action": (rec.get("action") or "").lower(), "from_zone": rec.get("from_zone", ""),
            "to_zone": rec.get("to_zone", ""), "proto": rec.get("proto", ""), "bytes": nbytes,
            "threat": rec.get("threat", "") if typ == "THREAT" else "",
            "severity": (rec.get("severity") or "").lower() if typ == "THREAT" else "",
            "source": "paloalto"}


def parse_csv_export(text: str) -> list[dict]:
    rows = csv.reader(io.StringIO(text))
    try:
        header = [h.strip().lower() for h in next(rows)]
    except StopIteration:
        return []
    idx = {}
    for key, names in HDR.items():
        for n in names:
            if n in header:
                idx[key] = header.index(n)
                break
    out = []
    for row in rows:
        rec = {k: row[i].strip() for k, i in idx.items() if i < len(row)}
        n = _norm(rec)
        if n:
            out.append(n)
    return out


def parse_syslog(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        m = SYSLOG_START.search(line)
        if not m:
            continue
        start = m.start() + (1 if line[m.start()] in " ," else 0)
        try:
            row = next(csv.reader([line[start:]]))
        except (StopIteration, csv.Error):
            continue
        rec = {k: row[i].strip() for k, i in SYS.items() if i < len(row)}
        n = _norm(rec)
        if n:
            out.append(n)
    return out


def read_logs(panos_dir: Path, hours: int) -> list[dict]:
    if not panos_dir.is_dir():
        return []
    cutoff = (datetime.now() - timedelta(hours=hours)).timestamp()
    out: list[dict] = []
    for f in sorted(panos_dir.iterdir()):
        if not f.is_file() or f.suffix.lower() not in (".csv", ".log", ".txt"):
            continue
        try:
            text = f.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        recs = parse_csv_export(text) if f.suffix.lower() == ".csv" else parse_syslog(text)
        out.extend(r for r in recs if r["ts"] >= cutoff)
    return out
