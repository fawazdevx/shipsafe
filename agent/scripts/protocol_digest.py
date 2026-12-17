"""Print the published digests of ShipSafe's protocols, to compare with what the Almanac lists for the agent."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from uagents import Protocol  # noqa: E402
from uagents_core.contrib.protocols.chat import chat_protocol_spec  # noqa: E402

from shipsafe_agent.trust import TrustCheckRequest, TrustCheckResponse, trust_protocol  # noqa: E402

trust = trust_protocol()


@trust.on_message(TrustCheckRequest, replies=TrustCheckResponse)
async def _h(ctx, sender, msg):  # same shape as the agent's handler, so the manifest matches
    pass


chat = Protocol(spec=chat_protocol_spec)
print("trust", trust.digest.removeprefix("proto:"))
print("chat ", chat.digest.removeprefix("proto:"))
