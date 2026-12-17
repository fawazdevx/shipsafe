"""ShopperBot: a demo shopping agent that asks ShipSafe before it trusts a checkout page (ISC-47).

Usage:  uv run python scripts/shopper_bot.py [--mailbox] <shipsafe-agent-address> <checkout-url> [<checkout-url> ...]

--mailbox  Use when ShipSafe runs on another host (Railway). ShopperBot gets a stable demo identity and connects its own
           Agentverse mailbox with AGENTVERSE_API_KEY from agent/.env, so ShipSafe's replies can reach it. Without it,
           ShopperBot only gives a 127.0.0.1 address, which works only when ShipSafe runs on the same machine.

For each URL it sends a ShipSafeTrustCheck request and decides from the verdict:
  go      -> proceeds to checkout
  caution -> stops and asks its human first
  stop    -> refuses to enter payment details
  unknown -> refuses: no evidence is not a pass
It checks ShipSafe's signature itself with uagents' own Identity.verify_digest before trusting the verdict.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from uagents import Agent, Context  # noqa: E402
from uagents_core.identity import Identity  # noqa: E402
import httpx  # noqa: E402

from shipsafe_agent.trust import TrustCheckRequest, TrustCheckResponse, trust_protocol  # noqa: E402

DEADLINE = 200


def host_of(url: str) -> str:
    u = url.strip().lower()
    u = u.split("://", 1)[-1]
    return u.split("/", 1)[0].split("?", 1)[0].rstrip(".")


def finish(code: int) -> None:
    """Exit at once. sys.exit inside the agent loop triggers a page of uagents shutdown noise after the result."""
    sys.stdout.flush()
    os._exit(code)
# A public demo identity: it holds nothing and only receives verdicts. Override with SHOPPERBOT_SEED.
DEMO_SEED = "shipsafe shopperbot demo agent, public seed, holds nothing"

DECISION = {
    "go": "✅ PROCEED     checkout looks safe enough to continue",
    "caution": "⚠️  ASK HUMAN  weak spots found; asking my user before paying",
    "stop": "🛑 REFUSE      not entering payment details on this site",
    "unknown": "🛑 REFUSE      ShipSafe could not assess it; no evidence is not a pass",
}


def signature_ok(r: TrustCheckResponse, shipsafe: str) -> bool:
    if not (r.signer and r.signature and r.digest) or r.signer != shipsafe:
        return False
    try:
        return Identity.verify_digest(r.signer, bytes.fromhex(r.digest), r.signature)
    except Exception:
        return False


async def connect_mailbox(port: int) -> bool:
    """Same call as the Agent Inspector's Connect button; the key goes only to the local agent and on to Agentverse."""
    from shipsafe_agent.config import settings

    key = settings().agentverse_api_key
    if not key:
        print("ShopperBot: AGENTVERSE_API_KEY is missing in agent/.env, so --mailbox cannot connect.", flush=True)
        return False
    async with httpx.AsyncClient(timeout=60) as http:
        r = await http.post(f"http://127.0.0.1:{port}/connect", json={"user_token": key, "agent_type": "mailbox"})
    ok = r.status_code == 200 and r.json().get("success")
    print(f"ShopperBot: mailbox {'connected' if ok else 'connection failed (HTTP ' + str(r.status_code) + ')'}", flush=True)
    return bool(ok)


def build(shipsafe: str, urls: list[str], *, port: int = 8003, endpoint: bool = True, mailbox: bool = False) -> Agent:
    if mailbox:
        bot = Agent(name="shopperbot-demo", seed=os.environ.get("SHOPPERBOT_SEED", DEMO_SEED), port=port, mailbox=True)
    else:
        bot = Agent(name="shopperbot-demo", seed=secrets.token_hex(32), port=port,
                    endpoint=[f"http://127.0.0.1:{port}/submit"] if endpoint else None, enable_agent_inspector=False)
    proto = trust_protocol()
    state: dict = {"answers": 0, "start": None, "results": [], "pending": {host_of(u) for u in urls}, "done": False}

    @proto.on_message(TrustCheckResponse)
    async def on_verdict(ctx: Context, sender: str, r: TrustCheckResponse):
        key = host_of(r.url)
        if sender != shipsafe or key not in state["pending"]:
            ctx.logger.info(f"ignoring a reply this run did not ask for ({r.url})")
            return
        state["pending"].discard(key)
        signed = signature_ok(r, shipsafe)
        verdict = r.verdict if signed else "unknown"
        print(f"\n=== {r.url} ===", flush=True)
        print(f"ShipSafe verdict: {r.verdict.upper()}  score {r.score}/100  grade {r.grade}  {'(cached)' if r.cached else '(fresh scan)'}", flush=True)
        for reason in r.reasons[:5]:
            print(f"  - {reason}", flush=True)
        print(f"Signature: {'valid, signed by ShipSafe ' + shipsafe[:16] + '…' if signed else 'missing or invalid, so treated as unknown'}", flush=True)
        if r.verify_url:
            print(f"Verify: {r.verify_url}", flush=True)
        print(f"ShopperBot: {DECISION.get(verdict, DECISION['unknown'])}", flush=True)
        state["results"].append((r.url, verdict, signed))
        state["answers"] += 1
        if state["answers"] >= len(urls):
            summary = ", ".join(f"{u}={v}{'' if s else '(unsigned)'}" for u, v, s in state["results"])
            print(f"\nSHOPPERBOT RESULT: {len(urls)} checked; {summary}", flush=True)
            state["done"] = True  # exit from the interval, after this message is removed from the mailbox

    bot.include(proto)

    @bot.on_event("startup")
    async def start(ctx: Context):
        if mailbox:
            await asyncio.sleep(3)  # let the local server come up before /connect
            if not await connect_mailbox(port):
                finish(1)
            await asyncio.sleep(5)  # registration settles before ShipSafe tries to reply
        state["start"] = datetime.now(timezone.utc)
        for url in urls:
            print(f"ShopperBot: about to check out on {url}; asking ShipSafe first…", flush=True)
            await ctx.send(shipsafe, TrustCheckRequest(url=url))

    @bot.on_interval(period=1.0)
    async def deadline(ctx: Context):
        if state["done"]:
            finish(0)
        if state["start"] and (datetime.now(timezone.utc) - state["start"]).total_seconds() > DEADLINE:
            print(f"SHOPPERBOT RESULT: timed out with {state['answers']} of {len(urls)} answers", flush=True)
            finish(1)

    return bot


if __name__ == "__main__":
    args = sys.argv[1:]
    use_mailbox = "--mailbox" in args
    args = [a for a in args if a != "--mailbox"]
    if len(args) < 2:
        sys.exit(__doc__)
    build(args[0], args[1:], mailbox=use_mailbox).run()
