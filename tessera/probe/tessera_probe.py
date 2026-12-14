#!/usr/bin/env python3
"""Tessera path probe: runs in WSL (real ICMP and TTL-exceeded replies, unlike Docker Desktop's userspace NAT).

Works like SolarWinds NetPath: everything it sends is TCP to the service's own port (default 443), so the
firewall needs no ping or traceroute opened outbound. Routers on the way still answer expiring probes with
ICMP time-exceeded, which has to be allowed back in (as for every TTL-based tool).

Every CHECK_SECONDS: three TCP handshakes to each target's port (loss, handshake latency). Every TRACE_SECONDS,
and immediately when a target changes state: TCP traceroute in several fixed-flow rounds, so routers that share
load per flow (ECMP / redundant paths) show up with the links between them. Each router is labelled with its
network operator (AS number and name) from Team Cymru's DNS service: DNS only, cached for a week.

Writes <out>/latest.json atomically (what Tessera reads) and appends one line per check to
<out>/history-YYYYMMDD.jsonl (kept HISTORY_DAYS). Towards the network it only opens TCP handshakes and TTL-limited TCP SYNs, plus DNS lookups.
Standard library only.  Usage:  tessera_probe.py [--out DIR] [--targets FILE] [--once]"""
import argparse
import concurrent.futures as cf
import datetime as dt
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

CHECK_SECONDS = 60
TRACE_SECONDS = 30 * 60
FLOW_ROUNDS = 6           # TCP traceroute, one fixed source port per round = one consistent flow = one real path
DEFAULT_PORT = 443
CONNECT_TIMEOUT = 2.0
ASN_TTL = 7 * 86400
MAX_HOPS = 20
HISTORY_POINTS = 120      # sparkline: last 2 hours at one check a minute
HISTORY_DAYS = 7
DOWN_AFTER = 2            # consecutive failed checks before a target is "down" (one lost minute is not an outage)

DEFAULT_TARGETS = [
    {"name": "Google DNS", "host": "8.8.8.8"},
    {"name": "Cloudflare DNS", "host": "1.1.1.1"},
    {"name": "Telegram API", "host": "api.telegram.org"},
    {"name": "GitHub", "host": "github.com"},
    {"name": "Yle", "host": "yle.fi"},
]

IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$|^[0-9a-fA-F:]+:[0-9a-fA-F:]*$")


def log(msg: str) -> None:
    print(f"{dt.datetime.now():%H:%M:%S} {msg}", file=sys.stderr, flush=True)


def resolve(host: str) -> str:
    try:
        return socket.gethostbyname(host)
    except OSError:
        return ""


def tcp_check(ip: str, port: int, tries: int = 3) -> dict:
    """Reachability the way an application sees it: time to complete (or be refused by) a TCP handshake.
    A refusal (RST) still proves the host is up and reachable; only timeouts and unreachables count as loss."""
    rtts, refused = [], 0
    for _ in range(tries):
        t0 = time.perf_counter()
        try:
            with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT):
                pass
            rtts.append((time.perf_counter() - t0) * 1000)
        except ConnectionRefusedError:
            rtts.append((time.perf_counter() - t0) * 1000)
            refused += 1
        except OSError:
            pass
        time.sleep(0.2)
    return {"loss": round(100 * (tries - len(rtts)) / tries), "rtt_ms": round(sum(rtts) / len(rtts), 2) if rtts else None,
            "refused": refused == len(rtts) and refused > 0}


def parse_traceroute(text: str) -> dict[int, dict]:
    """' 3  10.0.0.1  1.2 ms  10.0.0.2  1.5 ms *'  ->  {3: {"10.0.0.1": [1.2], "10.0.0.2": [1.5]}, ...}"""
    hops: dict[int, dict] = {}
    for line in text.splitlines()[1:]:
        tok = line.split()
        if not tok or not tok[0].isdigit():
            continue
        ttl, cur, addrs = int(tok[0]), None, {}
        for t in tok[1:]:
            if IP_RE.match(t):
                cur = t
                addrs.setdefault(cur, [])
            elif cur and re.match(r"^[\d.]+$", t):
                addrs[cur].append(float(t))
        hops[ttl] = addrs
    return hops


def _run(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=90).stdout
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return ""


def trace(ip: str, port: int = DEFAULT_PORT) -> dict:
    """Routers per hop, plus the links between them.

    Load balancers hash the flow (addresses + ports) to pick a next router. A TCP traceroute with a fixed
    source port keeps the flow constant for every TTL, so one round is one real path through the
    balancers (the Paris traceroute idea); different source ports find the parallel paths. The links
    are therefore observed, not guessed."""
    merged: dict[int, dict] = {}
    links: dict[tuple, int] = {}
    reached = False
    for r in range(FLOW_ROUNDS):
        out = _run(["traceroute", "-n", "-T", "-p", str(port), f"--sport={41000 + 97 * r}", "-q", "1", "-w", "1",
                    "-m", str(MAX_HOPS), ip])
        hops = parse_traceroute(out)
        if not hops:
            continue
        prev = "src"
        for ttl in range(1, max(hops) + 1):
            addrs = hops.get(ttl, {})
            node = next(iter(addrs), None) or f"*{ttl}"
            for a, rtts in addrs.items():
                merged.setdefault(ttl, {}).setdefault(a, []).extend(rtts)
            merged.setdefault(ttl, {})
            links[(ttl, prev, node)] = links.get((ttl, prev, node), 0) + 1
            prev = node
            if node == ip:
                reached = True
                break
    if not merged:
        return {"ts": time.time(), "error": "no traceroute output", "hops": [], "links": []}
    last = max((t for t, a in merged.items() if ip in a), default=max(merged))
    hops = [{"ttl": ttl, "addrs": [{"ip": a, "rtt_ms": round(min(r), 2) if r else None, "name": rdns(a), **asn(a)}
                                   for a, r in sorted(merged.get(ttl, {}).items())]} for ttl in range(1, last + 1)]
    return {"ts": time.time(), "reached": reached, "hops": hops, "flows": FLOW_ROUNDS, "port": port,
            "links": [{"ttl": t, "from": a, "to": b, "flows": n} for (t, a, b), n in sorted(links.items()) if t <= last]}


_rdns: dict[str, str] = {}


def rdns(ip: str) -> str:
    if ip not in _rdns:
        try:
            socket.setdefaulttimeout(1)
            _rdns[ip] = socket.gethostbyaddr(ip)[0][:60]
        except OSError:
            _rdns[ip] = ""
    return _rdns[ip]


# ---- network operator per router: Team Cymru IP-to-ASN over plain DNS (TXT), no WHOIS port needed ----
_asn: dict[str, dict] = {}
_asn_file: Path | None = None


def _resolver() -> str:
    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            if line.startswith("nameserver"):
                return line.split()[1]
    except OSError:
        pass
    return "1.1.1.1"


def dns_txt(name: str, timeout: float = 2.0) -> list[str]:
    """Minimal DNS TXT query (stdlib only)."""
    import random
    import struct
    qid = random.randint(0, 65535)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + b"".join(
        bytes([len(p)]) + p.encode() for p in name.strip(".").split(".")) + b"\0" + struct.pack(">HH", 16, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(q, (_resolver(), 53))
        data = s.recv(4096)
    rid, flags, qd, an = struct.unpack(">HHHH", data[:8])
    if rid != qid or flags & 0xF:
        return []
    i = 12
    for _ in range(qd):                      # skip question
        while data[i]:
            i += data[i] + 1
        i += 5
    out = []
    for _ in range(an):
        if data[i] & 0xC0 == 0xC0:
            i += 2
        else:
            while data[i]:
                i += data[i] + 1
            i += 1
        rtype, _, _, rdlen = struct.unpack(">HHIH", data[i:i + 10])
        i += 10
        if rtype == 16:
            j, txt = i, b""
            while j < i + rdlen:
                txt += data[j + 1:j + 1 + data[j]]
                j += 1 + data[j]
            out.append(txt.decode(errors="replace"))
        i += rdlen
    return out


def asn(ip: str) -> dict:
    """{"asn": 15169, "org": "GOOGLE"} for public IPv4 addresses; {} otherwise or on any failure."""
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return {}
    if a.version != 4 or not a.is_global:
        return {}
    hit = _asn.get(ip)
    if hit and time.time() - hit.get("t", 0) < ASN_TTL:
        return {k: v for k, v in hit.items() if k != "t"}
    info: dict = {}
    try:
        origin = dns_txt(".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com")
        if origin:
            num = origin[0].split("|")[0].split()[0]
            info["asn"] = int(num)
            desc = dns_txt(f"AS{num}.asn.cymru.com")
            if desc:
                org = desc[0].split("|")[-1].strip()
                org = re.sub(r",\s*[A-Z]{2}$", "", org)
                info["org"] = (org.split(" - ", 1)[1] if " - " in org else org)[:40]   # "EXAMPLE-AS - Example Oy" -> "Example Oy"
    except (OSError, ValueError, IndexError):
        return {}
    _asn[ip] = {**info, "t": time.time()}
    if _asn_file:
        try:
            write_json(_asn_file, _asn)
        except OSError:
            pass
    return info


def path_signature(t: dict | None) -> list:
    return [sorted(a["ip"] for a in h["addrs"]) for h in (t or {}).get("hops", [])]


def write_json(path: Path, data) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, separators=(",", ":")))
    os.replace(tmp, path)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "traces"))
    ap.add_argument("--targets", default=str(Path(__file__).resolve().parent / "targets.json"))
    ap.add_argument("--once", action="store_true", help="one check and one trace per target, then exit")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    if not shutil.which("traceroute"):
        log("traceroute missing: apt install traceroute")
    global _asn_file
    _asn_file = out / "asn-cache.json"
    try:
        _asn.update(json.loads(_asn_file.read_text()))
    except (OSError, ValueError):
        pass
    state_file = out / "latest.json"
    try:
        prev = json.loads(state_file.read_text())
        state = {t["name"]: t for t in prev.get("targets", [])}
    except (OSError, ValueError):
        state = {}
    log(f"probe started, writing to {out}")
    pool = cf.ThreadPoolExecutor(max_workers=3)      # traces run beside the minute checks, never in front of them
    pending: dict[str, cf.Future] = {}
    while True:
        try:
            targets = json.loads(Path(args.targets).read_text())
        except (OSError, ValueError):
            targets = DEFAULT_TARGETS
        now = time.time()
        results = []
        for t in targets[:20]:
            name, host = str(t["name"])[:40], str(t["host"])[:120]
            port = int(t.get("port") or DEFAULT_PORT)
            s = state.get(name, {})
            ip = resolve(host) if not IP_RE.match(host) else host
            p = tcp_check(ip, port) if ip else {"loss": 100, "rtt_ms": None, "error": "dns"}
            ok = p["loss"] < 100
            fails = 0 if ok else s.get("fails", 0) + 1
            up = ok or fails < DOWN_AFTER
            hist = (s.get("history") or [])[-(HISTORY_POINTS - 1):] + [[round(now), p["rtt_ms"], p["loss"]]]
            changed_state = s and s.get("up", True) != up
            path, prev_path = s.get("path"), s.get("prev_path")
            path_changed_at = s.get("path_changed_at")
            job = pending.get(name)
            if job and job.done():                       # a finished background trace: adopt it
                pending.pop(name)
                try:
                    new = job.result()
                except Exception as e:  # noqa: BLE001
                    new = {"ts": now, "error": type(e).__name__, "hops": [], "links": []}
                if path and new.get("hops") and path_signature(new) != path_signature(path):
                    prev_path, path_changed_at = path, now
                    log(f"path to {name} changed")
                if new.get("hops") or not path:
                    path = new
                else:                                    # failed trace: keep the last good one, note the try
                    path = {**path, "last_error": new.get("error"), "ts": now}
            due = not path or "links" not in path or path.get("port") != port or now - path.get("ts", 0) > TRACE_SECONDS or changed_state
            if ip and args.once:
                path = trace(ip, port)                   # --once: trace in line, so the test round shows it
            elif ip and due and name not in pending:
                pending[name] = pool.submit(trace, ip, port)
            if changed_state:
                log(f"{name} {'UP' if up else 'DOWN'}")
            entry = {"name": name, "host": host, "port": port, "method": "tcp", "refused": p.get("refused", False),
                     "ip": ip, "up": up, "fails": fails, "loss": p["loss"],
                     "rtt_ms": p["rtt_ms"], "error": p.get("error"), "checked": now, "history": hist,
                     "down_since": None if up else (s.get("down_since") or now), "path": path, "prev_path": prev_path,
                     "path_changed_at": path_changed_at}
            state[name] = entry
            results.append(entry)
        write_json(state_file, {"ts": now, "probe": socket.gethostname(), "interval": CHECK_SECONDS, "targets": results})
        day = out / f"history-{dt.date.today():%Y%m%d}.jsonl"
        with day.open("a") as f:
            f.write(json.dumps({"ts": round(now), "r": [[e["name"], e["rtt_ms"], e["loss"]] for e in results]}) + "\n")
        for old in out.glob("history-*.jsonl"):
            if old.stat().st_mtime < now - HISTORY_DAYS * 86400:
                old.unlink(missing_ok=True)
        if args.once:
            return 0
        time.sleep(max(5, CHECK_SECONDS - (time.time() - now)))


if __name__ == "__main__":
    sys.exit(main())
