"""Writes a realistic traces/latest.json for tests and UI work (python tests/make_paths_fixture.py DIR)."""
import json, math, random, sys, time
from pathlib import Path


# Documentation address ranges (RFC 5737) with illustrative operator labels: no real router addresses.
ORGS = {"198.51.100.": (64500, "Example ISP"), "203.0.113.9": (15169, "GOOGLE"), "203.0.113.92": (15169, "GOOGLE"),
        "8.8.8.8": (15169, "GOOGLE"), "203.0.113.135": (64501, "Example Transit"), "203.0.113.11": (64501, "Example Transit"),
        "203.0.113.10": (13335, "CLOUDFLARENET"), "1.1.1.1": (13335, "CLOUDFLARENET"), "192.0.2.4": (36459, "GITHUB"),
        "192.0.2.220": (62041, "TELEGRAM")}


def org(ip):
    for k, (a, o) in ORGS.items():
        if ip.startswith(k):
            return {"asn": a, "org": o}
    return {}


def hop(ttl, *ips):
    return {"ttl": ttl, "addrs": [{"ip": ip, "rtt_ms": round(0.4 + ttl * 1.3 + random.random(), 2), "name": n, **org(ip)} for ip, n in ips]}


def build(now=None):
    now = now or time.time(); random.seed(4)
    base = [hop(1, ("172.26.32.1", "")), hop(2, ("192.168.1.1", "pa-440.lan")), hop(3, ("100.64.12.1", ""))]
    isp = [hop(4, ("198.51.100.1", "core-1.isp.example"), ("198.51.100.5", "core-2.isp.example")),
           hop(5, ("198.51.100.14", ""), ("198.51.100.18", ""))]
    def hist(mean, loss_at=()):
        return [[round(now - 60 * (119 - i)), None if i in loss_at else round(mean + 2 * math.sin(i / 7) + random.random(), 1),
                 100 if i in loss_at else 0] for i in range(120)]
    t = lambda name, host, ip, hops, up=True, **kw: {"name": name, "host": host, "ip": ip, "up": up, "port": 443, "method": "tcp", "fails": 0 if up else 4,
        "loss": 0 if up else 100, "rtt_ms": None if not up else round(hops[-1]["addrs"][0]["rtt_ms"], 1), "checked": now,
        "history": kw.pop("history"), "down_since": None if up else now - 240,
        "path": {"ts": now - 600, "reached": up, "hops": hops, "flows": 6, "links": kw.pop("links", [])},
        "prev_path": kw.pop("prev", None), "path_changed_at": kw.pop("changed", None), **kw}
    google = base + isp + [hop(6, ("203.0.113.92", ""), ("203.0.113.9", "")), {"ttl": 7, "addrs": []}, hop(8, ("8.8.8.8", "dns.google"))]
    cf = base + isp + [hop(6, ("203.0.113.10", "edge.cf.example")), hop(7, ("1.1.1.1", "one.one.one.one"))]
    gh = base + [hop(4, ("198.51.100.5", "core-2.isp.example"))] + [hop(5, ("203.0.113.135", "transit.example")), hop(6, ("192.0.2.4", ""))]
    gh_prev = base + isp + [hop(6, ("203.0.113.135", "transit.example")), hop(7, ("192.0.2.4", ""))]
    tg = base + isp + [hop(6, ("203.0.113.11", "transit.example")), {"ttl": 7, "addrs": []}, {"ttl": 8, "addrs": []}]
    def links(hops, flows):
        """flows: per flow, the index of the address taken at each hop (0 when single)."""
        out = {}
        for fl in flows:
            prev = "src"
            for h, i in zip(hops, fl):
                node = h["addrs"][min(i, len(h["addrs"]) - 1)]["ip"] if h["addrs"] else f"*{h['ttl']}"
                out[(h["ttl"], prev, node)] = out.get((h["ttl"], prev, node), 0) + 1
                prev = node
        return [{"ttl": t, "from": a, "to": b, "flows": n} for (t, a, b), n in out.items()]
    flows6 = [[0, 0, 0, 0, 0, 0, 0, 0], [0, 0, 0, 1, 0, 1, 0, 0], [0, 0, 0, 1, 1, 1, 0, 0], [0, 0, 0, 0, 1, 0, 0, 0],
              [0, 0, 0, 1, 1, 0, 0, 0], [0, 0, 0, 0, 0, 1, 0, 0]]
    google_links, cf_links = links(google, flows6), links(cf, flows6)
    gh_links, ghp_links, tg_links = links(gh, flows6), links(gh_prev, flows6), links(tg, flows6)
    return {"ts": now - 20, "probe": "lab-laptop", "interval": 60, "targets": [
        t("Google DNS", "8.8.8.8", "8.8.8.8", google, history=hist(7.2), links=google_links),
        t("Cloudflare DNS", "1.1.1.1", "1.1.1.1", cf, history=hist(6.1, loss_at=(40,)), links=cf_links),
        t("Telegram API", "api.telegram.org", "192.0.2.220", tg, up=False, history=hist(38, loss_at=range(115, 120)), error=None, links=tg_links),
        t("GitHub", "github.com", "192.0.2.4", gh, history=hist(31), prev={"ts": now - 4000, "hops": gh_prev, "links": ghp_links}, changed=now - 2200, links=gh_links),
    ]}


if __name__ == "__main__":
    d = Path(sys.argv[1]); d.mkdir(parents=True, exist_ok=True)
    (d / "latest.json").write_text(json.dumps(build()))
