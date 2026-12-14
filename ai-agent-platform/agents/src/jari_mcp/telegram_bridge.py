"""Telegram transport for the comms gateway (Bot API, long polling - no inbound port, no webhook).

The bridge reaches api.telegram.org only through the jari-stack egress proxy (Squid allowlist).
Telegram bot chats are NOT end-to-end encrypted: the finance agent refuses this channel
(see channels_denied in its register entry), and every reply is redacted.

Env:
  TELEGRAM_BOT_TOKEN      from @BotFather - a secret
  TELEGRAM_ALLOWED_IDS    comma-separated numeric Telegram user ids (first = owner, gets the digest).
                          Leave empty for setup mode: the bot then only answers /whoami.
  TELEGRAM_PROXY          http://egress-proxy:3128
  TELEGRAM_RATE_PER_HOUR  default 20 per sender
  DIGEST_AT               HH:MM local time for the daily security digest ("" disables)
"""
import asyncio
import os

import httpx

from jari_mcp.agent import audit
from jari_mcp.gateway import Gateway, masked

TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
ALLOWED = [i.strip() for i in os.environ.get("TELEGRAM_ALLOWED_IDS", "").split(",") if i.strip()]
PROXY = os.environ.get("TELEGRAM_PROXY") or None
API = os.environ.get("TELEGRAM_API", "https://api.telegram.org")


async def amain() -> None:
    if not TOKEN:
        raise SystemExit("Set TELEGRAM_BOT_TOKEN")
    base = f"{API}/bot{TOKEN}"
    async with httpx.AsyncClient(timeout=70, proxy=PROXY, trust_env=False) as http:
        async def send(chat_id: str, text: str) -> None:
            r = await http.post(f"{base}/sendMessage", json={"chat_id": int(chat_id), "text": text,
                                                              "disable_web_page_preview": True})
            if r.status_code >= 300:
                audit("error", agent="comms", channel="telegram", reason=f"send failed HTTP {r.status_code}")

        gw = Gateway("telegram", ALLOWED, send, int(os.environ.get("TELEGRAM_RATE_PER_HOUR", "20")),
                     os.environ.get("DIGEST_AT", "07:00"))
        setup_mode = not ALLOWED
        audit("start", agent="comms", channel="telegram",
              reason="SETUP MODE: only /whoami answered" if setup_mode else f"{len(ALLOWED)} allowed sender(s)")

        async def poll() -> None:
            offset = 0
            while True:
                try:
                    r = await http.get(f"{base}/getUpdates", params={"offset": offset, "timeout": 50,
                                                                    "allowed_updates": '["message"]'})
                    for upd in r.json().get("result", []) if r.status_code == 200 else []:
                        offset = upd["update_id"] + 1
                        msg = upd.get("message") or {}
                        chat, user = msg.get("chat") or {}, msg.get("from") or {}
                        text = msg.get("text")
                        if not text or chat.get("type") != "private" or user.get("is_bot"):
                            continue  # private 1:1 text only - no groups, no bots
                        uid = str(user.get("id", ""))
                        if setup_mode:
                            if text.strip().lower().startswith("/whoami"):
                                audit("whoami", agent="comms", channel="telegram", reason=masked(uid))
                                await send(str(chat["id"]), f"Your Telegram user id: {uid}\n"
                                           "Put it in TELEGRAM_ALLOWED_IDS and restart the bridge.")
                            continue
                        await gw.handle(uid, text)  # private chat: chat id == user id
                    if r.status_code != 200:
                        audit("error", agent="comms", channel="telegram", reason=f"getUpdates HTTP {r.status_code}")
                        await asyncio.sleep(10)
                except (httpx.HTTPError, ValueError, KeyError) as e:
                    audit("error", agent="comms", channel="telegram", reason=f"poll: {type(e).__name__}")
                    await asyncio.sleep(10)

        await asyncio.gather(poll(), gw.digest_loop())


def main() -> None:
    asyncio.run(amain())


if __name__ == "__main__":
    main()
