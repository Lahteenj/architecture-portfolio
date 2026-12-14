#!/usr/bin/env python3
"""Tessera path probe: runs in WSL (real ICMP and TTL-exceeded replies, unlike Docker Desktop's userspace NAT).

Works like SolarWinds NetPath: reachability is TCP to the service's own port (default 443). Per hop it sends
probes whose TTL expires exactly at that hop (the firewalking idea): ICMP echo by default, because many
provider routers answer those but not TCP; set "hops": "tcp" on a target for strictly TCP-only probing. Routers on the way still answer expiring probes with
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
ICMP_ROUNDS = 2           # plus ICMP echo with expiring TTLs: many routers answer these but not TCP probes
DEFAULT_HOPS = "icmp"     # per-minute hop measurement: "icmp" (echo, TTL stops at each hop) or "tcp" (strict: TCP only)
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


_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOST_RE = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})*$")


def valid_target(t) -> bool:
    """The target file is written by Tessera (a container); this probe runs as root and hands the host to
    traceroute. So check it again here: a host starting with '-' would be taken as a command option."""
    import ipaddress
    if not isinstance(t, dict) or not str(t.get("name", "")).strip() or len(str(t.get("name"))) > 40:
        return False
    host = str(t.get("host", ""))
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOST_RE.match(host):
            log(f"ignoring target with an invalid host: {host[:60]!r}")
            return False
    try:
        return 1 <= int(t.get("port", DEFAULT_PORT)) <= 65535
    except (TypeError, ValueError):
        return False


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


def trace(ip: str, port: int = DEFAULT_PORT, hops_method: str = DEFAULT_HOPS) -> dict:
    """Routers per hop, plus the links between them.

    Load balancers hash the flow (addresses + ports) to pick a next router. A TCP traceroute with a fixed
    source port keeps the flow constant for every TTL, so one round is one real path through the
    balancers (the Paris traceroute idea); different source ports find the parallel paths. The links
    are therefore observed, not guessed."""
    merged: dict[int, dict] = {}
    links: dict[tuple, int] = {}
    reached = False
    rounds = [["-T", "-p", str(port), f"--sport={41000 + 97 * r}"] for r in range(FLOW_ROUNDS)]
    if hops_method == "icmp":                  # an ICMP echo run keeps one identifier: also one flow, also links
        rounds += [["-I"] for _ in range(ICMP_ROUNDS)]
    for mode in rounds:
        out = _run(["traceroute", "-n", *mode, "-q", "1", "-w", "1", "-m", str(MAX_HOPS), ip])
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
    return {"ts": time.time(), "reached": reached, "hops": hops, "flows": len(rounds), "port": port, "hops_method": hops_method,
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
    ttl = ASN_TTL if hit and hit.get("asn") else 3600      # an empty answer is retried after an hour, not a week
    if hit and time.time() - hit.get("t", 0) < ttl:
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


def route_changed(old: dict | None, new: dict | None) -> bool:
    """A real change: at some hop both traces got answers, and not one router is shared.
    Silence is not a change (a router may stop answering probes), and a different subset of the same
    load-balanced routers is not a change either."""
    a = {h["ttl"]: {x["ip"] for x in h["addrs"]} for h in (old or {}).get("hops", []) if h["addrs"]}
    b = {h["ttl"]: {x["ip"] for x in h["addrs"]} for h in (new or {}).get("hops", []) if h["addrs"]}
    return any(a[t].isdisjoint(b[t]) for t in a.keys() & b.keys())


def hop_check(ip: str, port: int = DEFAULT_PORT, method: str = DEFAULT_HOPS) -> list[list]:
    """Per-hop latency and loss, once a minute: probes whose TTL runs out exactly at each hop, 3 per hop,
    one flow (like mtr). method "icmp" = ICMP echo (most routers answer), "tcp" = TCP SYN to the service
    port (strict: nothing but TCP leaves). [[ttl, router, avg_ms, loss_pct], ...]; router None = no answer."""
    mode = ["-I"] if method == "icmp" else ["-T", "-p", str(port), "--sport=40999"]
    hops = parse_traceroute(_run(["traceroute", "-n", *mode, "-q", "3", "-w", "1", "-m", str(MAX_HOPS), ip]))
    out = []
    for ttl in range(1, max(hops, default=0) + 1):
        addrs = hops.get(ttl, {})
        rtts = [r for v in addrs.values() for r in v]
        router = max(addrs, key=lambda k: len(addrs[k])) if addrs else None
        out.append([ttl, router, round(sum(rtts) / len(rtts), 2) if rtts else None, round(100 * (1 - len(rtts) / 3))])
        if router == ip:
            break
    return out


def append_jsonl(path: Path, rec: dict) -> None:
    with path.open("a") as f:
        f.write(json.dumps(rec, separators=(",", ":")) + "\n")


def write_json(path: Path, data) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, separators=(",", ":")))
    os.replace(tmp, path)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "traces"))
    ap.add_argument("--targets", default=str(Path(__file__).resolve().parent.parent / "targets" / "targets.json"),
                    help="edited from Tessera's Paths tab; seeded from probe/targets.json on first start")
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
    tfile = Path(args.targets)
    seed = Path(__file__).resolve().parent / "targets.json"
    if not tfile.exists() and seed.exists():
        tfile.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(seed, tfile)
    log(f"probe started, writing to {out}, targets from {tfile}")
    pool = cf.ThreadPoolExecutor(max_workers=4)      # traces run beside the minute checks, never in front of them
    pending: dict[str, cf.Future] = {}
    pending_hops: dict[str, cf.Future] = {}
    while True:
        try:
            targets = [t for t in json.loads(tfile.read_text()) if valid_target(t)]
        except (OSError, ValueError, TypeError, AttributeError):
            targets = DEFAULT_TARGETS
        now = time.time()
        results = []
        for t in targets[:20]:
            name, host = str(t["name"])[:40], str(t["host"])[:120]
            port = int(t.get("port") or DEFAULT_PORT)
            hops_method = "tcp" if str(t.get("hops", DEFAULT_HOPS)).lower() == "tcp" else "icmp"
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
                if new.get("hops"):
                    append_jsonl(out / f"routes-{dt.date.today():%Y%m%d}.jsonl",
                                 {"ts": round(new["ts"]), "name": name, "hops": new["hops"], "links": new.get("links", []),
                                  "flows": new.get("flows"), "port": port})
                if path and new.get("hops") and route_changed(path, new):
                    prev_path, path_changed_at = path, now
                    log(f"path to {name} changed")
                if new.get("hops") or not path:
                    path = new
                else:                                    # failed trace: keep the last good one, note the try
                    path = {**path, "last_error": new.get("error"), "ts": now}
            due = not path or "links" not in path or path.get("port") != port or path.get("hops_method", "tcp") != hops_method or now - path.get("ts", 0) > TRACE_SECONDS or changed_state
            if ip and args.once:
                path = trace(ip, port, hops_method)      # --once: trace in line, so the test round shows it
            elif ip and due and name not in pending:
                pending[name] = pool.submit(trace, ip, port, hops_method)
            hops_now = s.get("hops_now")
            hjob = pending_hops.get(name)
            if hjob and hjob.done():
                pending_hops.pop(name)
                try:
                    hops_now = hjob.result()
                    append_jsonl(out / f"hops-{dt.date.today():%Y%m%d}.jsonl", {"ts": round(now), "name": name, "h": hops_now})
                except Exception:  # noqa: BLE001 - one missed minute of hop data is not worth a crash
                    pass
            if ip and not args.once and name not in pending_hops:
                pending_hops[name] = pool.submit(hop_check, ip, port, hops_method)
            if changed_state:
                log(f"{name} {'UP' if up else 'DOWN'}")
            entry = {"name": name, "host": host, "port": port, "method": "tcp", "hops_method": hops_method, "refused": p.get("refused", False),
                     "ip": ip, "up": up, "fails": fails, "loss": p["loss"],
                     "rtt_ms": p["rtt_ms"], "error": p.get("error"), "checked": now, "history": hist,
                     "down_since": None if up else (s.get("down_since") or now), "path": path, "prev_path": prev_path,
                     "path_changed_at": path_changed_at, "hops_now": hops_now}
            state[name] = entry
            results.append(entry)
        write_json(state_file, {"ts": now, "probe": socket.gethostname(), "interval": CHECK_SECONDS, "targets": results})
        day = out / f"history-{dt.date.today():%Y%m%d}.jsonl"
        with day.open("a") as f:
            f.write(json.dumps({"ts": round(now), "r": [[e["name"], e["rtt_ms"], e["loss"]] for e in results]}) + "\n")
        for old in [*out.glob("history-*.jsonl"), *out.glob("hops-*.jsonl"), *out.glob("routes-*.jsonl")]:
            if old.stat().st_mtime < now - HISTORY_DAYS * 86400:
                old.unlink(missing_ok=True)
        if args.once:
            return 0
        time.sleep(max(5, CHECK_SECONDS - (time.time() - now)))


if __name__ == "__main__":
    sys.exit(main())
