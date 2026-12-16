"""End-to-end probe: a throwaway local agent chats with ShipSafe through the Almanac and its Agentverse mailbox.

Usage:  uv run python scripts/chat_probe.py <shipsafe-agent-address> [domain]
Sends "<domain>", then "YES", and prints every reply. Exits 0 when a report reply arrives.
"""

from __future__ import annotations

import secrets
import sys
from datetime import datetime, timezone
from uuid import uuid4

from uagents import Agent, Context, Protocol
from uagents_core.contrib.protocols.chat import ChatAcknowledgement, ChatMessage, TextContent, chat_protocol_spec

TARGET = sys.argv[1]
DOMAIN = sys.argv[2] if len(sys.argv) > 2 else "example.com"
DEADLINE = 150

probe = Agent(name="shipsafe-probe", seed=secrets.token_hex(32), port=8002,
              endpoint=["http://127.0.0.1:8002/submit"], enable_agent_inspector=False)
chat = Protocol(spec=chat_protocol_spec)
state = {"sent_yes": False, "acks": 0, "done": False, "start": None}


def msg(text: str) -> ChatMessage:
    return ChatMessage(content=[TextContent(type="text", text=text)], msg_id=uuid4(), timestamp=datetime.now(timezone.utc))


@chat.on_message(ChatMessage)
async def on_reply(ctx: Context, sender: str, m: ChatMessage):
    await ctx.send(sender, ChatAcknowledgement(timestamp=datetime.now(timezone.utc), acknowledged_msg_id=m.msg_id))
    text = m.text()
    print(f"\n--- reply from {sender[:16]}… ---\n{text}\n", flush=True)
    if "YES" in text and not state["sent_yes"]:
        state["sent_yes"] = True
        await ctx.send(TARGET, msg("YES"))
    elif "Score" in text or "could not" in text or "can't" in text or "couldn't" in text:
        state["done"] = "Score" in text
        print(f"PROBE RESULT: {'report received' if state['done'] else 'error reply'}; acks={state['acks']}", flush=True)
        sys.exit(0 if state["done"] else 1)


@chat.on_message(ChatAcknowledgement)
async def on_ack(ctx: Context, sender: str, m: ChatAcknowledgement):
    state["acks"] += 1


probe.include(chat)


@probe.on_event("startup")
async def start(ctx: Context):
    state["start"] = datetime.now(timezone.utc)
    await ctx.send(TARGET, msg(f"Please check {DOMAIN}"))


@probe.on_interval(period=5.0)
async def deadline(ctx: Context):
    if state["start"] and (datetime.now(timezone.utc) - state["start"]).total_seconds() > DEADLINE:
        print(f"PROBE RESULT: timed out; acks={state['acks']}", flush=True)
        sys.exit(1)


if __name__ == "__main__":
    probe.run()
