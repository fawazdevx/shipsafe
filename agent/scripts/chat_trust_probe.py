"""Run one chat message through the real Conversation against a real ShipSafe API and print the replies.

Usage:  uv run python scripts/chat_trust_probe.py <api base url> "is example.com safe to buy from?"
No agent key is used: reports already signed by ShipSafe show their stored signature; unsigned ones show none.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from shipsafe_agent.client import ShipSafeClient  # noqa: E402
from shipsafe_agent.conversation import Conversation  # noqa: E402


async def main(base: str, text: str) -> None:
    api = ShipSafeClient(base)

    async def send(msg: str) -> None:
        print(msg, "\n---", flush=True)

    try:
        await Conversation(api, "https://ship-safe.netlify.app").handle(text, {}, send)
    finally:
        await api.aclose()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    asyncio.run(main(sys.argv[1], sys.argv[2]))
