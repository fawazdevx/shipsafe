"""ShipSafe Security Agent on Fetch.ai uAgents, speaking the Agent Chat Protocol through an Agentverse mailbox.

Run:  uv run python -m shipsafe_agent.main
Then register it once with:  uv run python -m shipsafe_agent.connect
"""

from __future__ import annotations

import asyncio
import json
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
from .conversation import Conversation

DESCRIPTION = (
    "Passive website security assessment. Send a domain you own; after you confirm authorization, ShipSafe checks "
    "HTTPS, TLS, security headers, cookies, information disclosure and redirects, scores it, and gives fixes for your stack."
)


def build_agent() -> Agent:
    cfg = settings()
    if not cfg.has_seed:
        sys.exit("AGENT_SEED_PHRASE is missing or too short. Set it in agent/.env (see .env.example).")

    agent = Agent(
        name=cfg.name,
        seed=cfg.seed,
        port=cfg.port,
        mailbox=True,
        handle=cfg.handle,
        description=DESCRIPTION,
        readme_path=str(AGENT_DIR / "AGENT_README.md"),
        publish_agent_details=True,
        handle_messages_concurrently=True,
    )
    api = ShipSafeClient(cfg.api_url)
    convo = Conversation(api, cfg.web_url)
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
            await convo.handle(text, state, send)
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
                await convo.handle(text, state, send_and_save)
            except Exception:  # never leave the user without a reply
                ctx.logger.exception("handler failed")
                await send("Something went wrong on my side while handling that. Please try again.")
            finally:
                save(ctx, sender, state)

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
