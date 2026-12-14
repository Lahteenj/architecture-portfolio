"""Comms gateway core, shared by every chat channel (Telegram, Signal, later WhatsApp).
Deterministic code: no model decides who may talk to the agents.

Controls: sender allowlist, per-sender rate limit, commands, kill switch,
outbound redaction, audit with hashed sender ids, daily digest to the owner."""
import asyncio
import hashlib
import time
import uuid
from collections import defaultdict, deque
from typing import Awaitable, Callable

from jari_mcp import agent, news
from jari_mcp.agent import audit
from jari_mcp.config import KILL_SWITCH
from jari_mcp.redact import redact

MAX_REPLY = 3500

HELP = ("Jari agents (local, private)\n"
        "Ask anything in plain words - the manager routes it.\n"
        "/status  platform health\n/digest  security digest now\n"
        "/audit   what the agents did today\n"
        "/news    news: Finland, Brazil, global by category\n"
        "         /news brazil|finland|global|tech|business|politics|sport\n"
        "/stop    kill switch on (all agents stop)\n"
        "/resume  kill switch off\n/help    this text")

DIGEST_TASK = ("Write the daily security digest for the last 24 hours of jari-stack: network sessions "
               "(anything unusual or external), denied egress attempts, and a one-line verdict. "
               "Keep it under 15 lines.")


def masked(sender: str) -> str:
    """Never write phone numbers or chat ids to the audit log in clear text."""
    return "sha256:" + hashlib.sha256(sender.encode()).hexdigest()[:12]


class Gateway:
    def __init__(self, channel: str, allowed: list[str], send: Callable[[str, str], Awaitable[None]],
                 rate_per_hour: int = 20, digest_at: str = ""):
        self.channel, self.allowed, self._send = channel, set(allowed), send
        self.rate, self.digest_at = rate_per_hour, digest_at.strip()
        self._sent = defaultdict(deque)
        self.owner = allowed[0] if allowed else None  # first listed = owner, receives the digest

    def _rate_ok(self, sender: str) -> bool:
        q, now = self._sent[sender], time.time()
        while q and now - q[0] > 3600:
            q.popleft()
        if len(q) >= self.rate:
            return False
        q.append(now)
        return True

    async def send(self, to: str, text: str) -> None:
        text, hits = redact(text)
        if hits:
            audit("redacted", agent="comms", channel=self.channel, reason=str(hits))
        if len(text) > MAX_REPLY:
            text = text[:MAX_REPLY] + "\n[...truncated]"
        await self._send(to, text)

    async def handle(self, sender: str, text: str) -> None:
        cid = uuid.uuid4().hex[:12]
        who = masked(sender)
        if sender not in self.allowed:
            audit("sender_denied", agent="comms", channel=self.channel, cid=cid, reason=who)
            return  # silent: never confirm to strangers that a bot lives here
        if not self._rate_ok(sender):
            audit("rate_limited", agent="comms", channel=self.channel, cid=cid, reason=who)
            return
        cmd = text.strip().lower().split("@", 1)[0]  # Telegram may append @botname to commands
        audit("message", agent="comms", channel=self.channel, cid=cid, reason=who, chars=len(text))
        if cmd in ("/help", "/start", "help", "?"):
            return await self.send(sender, HELP)
        if cmd == "/stop":
            KILL_SWITCH.touch()
            audit("kill_switch", agent="comms", channel=self.channel, cid=cid, reason=f"on by {who}")
            return await self.send(sender, "Kill switch ON. All agents stop before their next step. /resume to undo.")
        if cmd == "/resume":
            KILL_SWITCH.unlink(missing_ok=True)
            audit("kill_switch", agent="comms", channel=self.channel, cid=cid, reason=f"off by {who}")
            return await self.send(sender, "Kill switch OFF. Agents may run again.")
        if cmd == "/news" or cmd.startswith("/news "):
            await self.send(sender, "Collecting news, about 1-3 minutes...")
            parts = await news.digest(cmd[6:].strip(), cid, self.channel)
            for part in parts[:-1]:
                await self.send(sender, part)
            return await self.send(sender, f"{parts[-1]}\n\nref {cid}")
        if cmd == "/status":
            answer = await agent.run("platform", "Report platform health briefly.", self.channel, cid)
        elif cmd == "/digest":
            answer = await agent.run("security", DIGEST_TASK, self.channel, cid)
        elif cmd == "/audit":
            answer = await agent.run("assurance", "Review the last 24 hours of agent activity.", self.channel, cid)
        else:
            await self.send(sender, "On it...")
            answer = await agent.run("manager", text[:2000], self.channel, cid)
        await self.send(sender, f"{answer}\n\nref {cid}")

    async def digest_loop(self) -> None:
        if not self.digest_at or not self.owner:
            return
        last = ""
        while True:
            today = time.strftime("%Y-%m-%d")
            if time.strftime("%H:%M") == self.digest_at and last != today:
                last = today
                cid = uuid.uuid4().hex[:12]
                answer = await agent.run("security", DIGEST_TASK, self.channel, cid)
                await self.send(self.owner, f"Daily security digest\n\n{answer}\n\nref {cid}")
                ncid = uuid.uuid4().hex[:12]
                parts = await news.digest("", ncid, self.channel)
                for part in parts[:-1]:
                    await self.send(self.owner, part)
                await self.send(self.owner, f"{parts[-1]}\n\nref {ncid}")
            await asyncio.sleep(30)
