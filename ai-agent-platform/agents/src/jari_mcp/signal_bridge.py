"""Signal transport for the comms gateway (signal-cli-rest-api, MODE=native, polling).

Env:
  SIGNAL_API              http://signal-api:8080
  SIGNAL_NUMBER           the bot's own number (+358...) - a dedicated number, never your own
  SIGNAL_ALLOWED          comma-separated numbers allowed to talk to the agents (first = owner)
  SIGNAL_POLL_SECONDS     default 5
  SIGNAL_RATE_PER_HOUR    default 20 per sender
  DIGEST_AT               HH:MM local time for the daily security digest ("" disables)
"""
import asyncio
import os

import httpx

from jari_mcp.agent import audit
from jari_mcp.gateway import Gateway

API = os.environ.get("SIGNAL_API", "http://signal-api:8080").rstrip("/")
NUMBER = os.environ.get("SIGNAL_NUMBER", "")
ALLOWED = [n.strip() for n in os.environ.get("SIGNAL_ALLOWED", "").split(",") if n.strip()]
POLL = int(os.environ.get("SIGNAL_POLL_SECONDS", "5"))


async def amain() -> None:
    if not NUMBER or not ALLOWED:
        raise SystemExit("Set SIGNAL_NUMBER and SIGNAL_ALLOWED")
    async with httpx.AsyncClient(timeout=60, trust_env=False) as http:
        async def send(to: str, text: str) -> None:
            r = await http.post(f"{API}/v2/send", json={"message": text, "number": NUMBER, "recipients": [to]})
            if r.status_code >= 300:
                audit("error", agent="comms", channel="signal", reason=f"send failed HTTP {r.status_code}")

        gw = Gateway("signal", ALLOWED, send, int(os.environ.get("SIGNAL_RATE_PER_HOUR", "20")),
                     os.environ.get("DIGEST_AT", "07:00"))
        audit("start", agent="comms", channel="signal", reason=f"{len(ALLOWED)} allowed sender(s)")

        async def poll() -> None:
            while True:
                try:
                    r = await http.get(f"{API}/v1/receive/{NUMBER}")
                    for item in r.json() if r.status_code == 200 else []:
                        env = item.get("envelope", {})
                        sender = env.get("sourceNumber") or env.get("source") or ""
                        text = (env.get("dataMessage") or {}).get("message")
                        if sender and text:
                            await gw.handle(sender, text)
                except (httpx.HTTPError, ValueError) as e:
                    audit("error", agent="comms", channel="signal", reason=f"receive: {type(e).__name__}")
                await asyncio.sleep(POLL)

        await asyncio.gather(poll(), gw.digest_loop())


def main() -> None:
    asyncio.run(amain())


if __name__ == "__main__":
    main()
