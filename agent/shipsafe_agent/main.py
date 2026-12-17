"""ShipSafe Security Agent on Fetch.ai uAgents, speaking the Agent Chat Protocol through an Agentverse mailbox.

Run:  uv run python -m shipsafe_agent.main
Then register it once with:  uv run python -m shipsafe_agent.connect
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from datetime import datetime, timezone
from uuid import uuid4

from uagents import Agent, Context, Protocol
from uagents_core.contrib.protocols.chat import (
    ChatAcknowledgement,
    ChatMessage,
    EndSessionContent,
    StartSessionContent,
    TextContent,
    chat_protocol_spec,
)

from . import __version__
from .client import ShipSafeClient
from .config import AGENT_DIR, settings
from .conversation import WATCH_INTERVAL, Conversation
from .trust import TrustCheckRequest, TrustCheckResponse, trust_check, trust_protocol

WATCH_INDEX = "watch-index"

DESCRIPTION = (
    "The security trust layer for agents. Other agents call the ShipSafeTrustCheck protocol with a URL and get a signed "
    "go / caution / stop verdict from a passive scan. Owners chat with it to scan a site they own (HTTPS, TLS, headers, "
    "cookies, disclosure, redirects, third-party scripts), get fixes for their stack, rescan to prove a fix, and have "
    "it watch the site and alert them when it gets worse."
)


def build_agent(*, seed: str | None = None, mailbox: bool = True, port: int | None = None) -> Agent:
    """The ShipSafe agent. Overrides exist for local end-to-end runs with a throwaway seed (scripts/local_e2e.py)."""
    cfg = settings()
    if seed is None and not cfg.has_seed:
        sys.exit("AGENT_SEED_PHRASE is missing or too short. Set it in agent/.env (see .env.example).")

    agent = Agent(
        name=cfg.name,
        seed=seed or cfg.seed,
        port=port or cfg.port,
        mailbox=mailbox,
        handle=cfg.handle,
        description=DESCRIPTION,
        readme_path=str(AGENT_DIR / "AGENT_README.md"),
        publish_agent_details=mailbox,
        handle_messages_concurrently=True,
    )
    api = ShipSafeClient(cfg.api_url)

    def sign(digest_hex: str) -> tuple[str, str]:
        # The agent's own Fetch.ai identity signs the report digest; the API verifies it against this address.
        return agent.address, agent.sign_digest(bytes.fromhex(digest_hex))

    interval = float(os.environ.get("WATCH_INTERVAL_SECONDS", WATCH_INTERVAL))
    convo = Conversation(api, cfg.web_url, signer=sign, watch_interval=interval)
    locks: dict[str, asyncio.Lock] = {}
    chat = Protocol(spec=chat_protocol_spec)

    def load(ctx: Context, sender: str) -> dict:
        raw = ctx.storage.get(f"s:{sender}")
        if isinstance(raw, str):
            try:
                return json.loads(raw)
            except ValueError:
                return {}
        return raw if isinstance(raw, dict) else {}

    def save(ctx: Context, sender: str, state: dict) -> None:
        ctx.storage.set(f"s:{sender}", json.dumps(state))

    @chat.on_message(ChatMessage)
    async def on_chat(ctx: Context, sender: str, msg: ChatMessage) -> None:
        # Acknowledge every message first (protocol requirement).
        await ctx.send(sender, ChatAcknowledgement(timestamp=datetime.now(timezone.utc), acknowledged_msg_id=msg.msg_id))

        if any(isinstance(c, EndSessionContent) for c in msg.content):
            return
        text = "\n".join(c.text for c in msg.content if isinstance(c, TextContent)).strip()
        starting = any(isinstance(c, StartSessionContent) for c in msg.content)
        ctx.logger.info(f"chat from {sender[:16]}… ({len(text)} chars)")
        if not text and not starting:
            return

        async def send(reply: str) -> None:
            await ctx.send(sender, ChatMessage(content=[TextContent(type="text", text=reply)], msg_id=uuid4(),
                                               timestamp=datetime.now(timezone.utc)))

        lock = locks.setdefault(sender, asyncio.Lock())
        if lock.locked():
            # A scan for this sender is in flight; the state marker answers "still running" without waiting.
            state = load(ctx, sender)
            if Conversation.seen(state, str(msg.msg_id)):
                return
            save(ctx, sender, state)
            await convo.handle(text, state, send, sender)
            return
        async with lock:
            state = load(ctx, sender)
            if Conversation.seen(state, str(msg.msg_id)):
                ctx.logger.info("duplicate message ignored")
                return

            async def send_and_save(reply: str) -> None:
                save(ctx, sender, state)  # persist "scanning" before a long wait so parallel messages see it
                await send(reply)

            try:
                await convo.handle(text, state, send_and_save, sender)
            except Exception:  # never leave the user without a reply
                ctx.logger.exception("handler failed")
                await send("Something went wrong on my side while handling that. Please try again.")
            finally:
                save(ctx, sender, state)
                index_watches(ctx, sender, state)

    def index_watches(ctx: Context, sender: str, state: dict) -> None:
        """Keep the list of senders who have watches, so the interval job does not scan all storage."""
        idx = set(ctx.storage.get(WATCH_INDEX) or [])
        has = bool(state.get("watches"))
        if has and sender not in idx:
            ctx.storage.set(WATCH_INDEX, sorted(idx | {sender}))
        elif not has and sender in idx:
            ctx.storage.set(WATCH_INDEX, sorted(idx - {sender}))

    @agent.on_interval(period=300.0)
    async def run_watches(ctx: Context) -> None:
        for sender in list(ctx.storage.get(WATCH_INDEX) or []):
            lock = locks.setdefault(sender, asyncio.Lock())
            if lock.locked():
                continue  # the owner is mid-conversation; check next tick
            async with lock:
                state = load(ctx, sender)
                for w in state.get("watches", []):
                    if not convo.due(w):
                        continue
                    alert = await convo.check_watch(w, sender)
                    save(ctx, sender, state)
                    ctx.logger.info(f"watch {w['host']} for {sender[:16]}…: {'alert' if alert else 'no change worth reporting'}")
                    if alert:
                        await ctx.send(sender, ChatMessage(content=[TextContent(type="text", text=alert)], msg_id=uuid4(),
                                                           timestamp=datetime.now(timezone.utc)))

    trust = trust_protocol()

    @trust.on_message(TrustCheckRequest, replies=TrustCheckResponse)
    async def on_trust(ctx: Context, sender: str, req: TrustCheckRequest) -> None:
        ctx.logger.info(f"trust check from {sender[:16]}…")
        res = await trust_check(api, req.url, sign=sign, web_url=cfg.web_url, user=sender)
        await ctx.send(sender, res)

    agent.include(trust, publish_manifest=True)

    @chat.on_message(ChatAcknowledgement)
    async def on_ack(ctx: Context, sender: str, msg: ChatAcknowledgement) -> None:
        pass

    agent.include(chat, publish_manifest=True)

    @agent.on_event("startup")
    async def startup(ctx: Context) -> None:
        ctx.logger.info(f"ShipSafe agent {__version__} address: {agent.address}")
        ctx.logger.info(f"ShipSafe API: {cfg.api_url}")
        try:
            h = await api.health()
            ctx.logger.info(f"API health: ok={h.get('ok', h.get('status'))}")
        except Exception as e:  # the agent still runs; each scan reports the outage to the user
            ctx.logger.warning(f"API not reachable at startup: {e}")

    @agent.on_event("shutdown")
    async def shutdown(ctx: Context) -> None:
        await api.aclose()

    return agent


def main() -> None:
    build_agent().run()


if __name__ == "__main__":
    main()
