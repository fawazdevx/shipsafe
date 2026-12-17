"""ShopperBot: a demo shopping agent that asks ShipSafe before it trusts a checkout page (ISC-47).

Usage:  uv run python scripts/shopper_bot.py <shipsafe-agent-address> <checkout-url> [<checkout-url> ...]

For each URL it sends a ShipSafeTrustCheck request and decides from the verdict:
  go      -> proceeds to checkout
  caution -> stops and asks its human first
  stop    -> refuses to enter payment details
  unknown -> refuses: no evidence is not a pass
It checks ShipSafe's signature itself with uagents' own Identity.verify_digest before trusting the verdict.
"""

from __future__ import annotations

import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from uagents import Agent, Context  # noqa: E402
from uagents_core.identity import Identity  # noqa: E402

from shipsafe_agent.trust import TrustCheckRequest, TrustCheckResponse, trust_protocol  # noqa: E402

DEADLINE = 200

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


def build(shipsafe: str, urls: list[str], *, port: int = 8003, endpoint: bool = True) -> Agent:
    bot = Agent(name="shopperbot-demo", seed=secrets.token_hex(32), port=port,
                endpoint=[f"http://127.0.0.1:{port}/submit"] if endpoint else None, enable_agent_inspector=False)
    proto = trust_protocol()
    state: dict = {"answers": 0, "start": None, "results": []}

    @proto.on_message(TrustCheckResponse)
    async def on_verdict(ctx: Context, sender: str, r: TrustCheckResponse):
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
            sys.exit(0)

    bot.include(proto)

    @bot.on_event("startup")
    async def start(ctx: Context):
        state["start"] = datetime.now(timezone.utc)
        for url in urls:
            print(f"ShopperBot: about to check out on {url}; asking ShipSafe first…", flush=True)
            await ctx.send(shipsafe, TrustCheckRequest(url=url))

    @bot.on_interval(period=5.0)
    async def deadline(ctx: Context):
        if state["start"] and (datetime.now(timezone.utc) - state["start"]).total_seconds() > DEADLINE:
            print(f"SHOPPERBOT RESULT: timed out with {state['answers']} of {len(urls)} answers", flush=True)
            sys.exit(1)

    return bot


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    build(sys.argv[1], sys.argv[2:]).run()
