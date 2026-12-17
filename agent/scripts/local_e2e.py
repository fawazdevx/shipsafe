"""Local end-to-end run of the trust layer, with no Agentverse involved.

Runs a ShipSafe agent with a THROWAWAY seed (never the real one) and ShopperBot in one uAgents Bureau, against a
ShipSafe API you start yourself:

  cd backend && PORT=8798 SHIPSAFE_DB=/tmp/e2e.db SHIPSAFE_AGENT_ADDRESS=<printed below> bun src/server.ts
  cd agent && SHIPSAFE_API_URL=http://127.0.0.1:8798 uv run python scripts/local_e2e.py --address   # prints the address
  cd agent && SHIPSAFE_API_URL=http://127.0.0.1:8798 uv run python scripts/local_e2e.py example.com github.com
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from uagents import Bureau  # noqa: E402
from uagents_core.identity import Identity  # noqa: E402

E2E_SEED = "shipsafe local end-to-end throwaway seed, not the production agent"

if __name__ == "__main__":
    if sys.argv[1:] == ["--address"]:
        print(Identity.from_seed(E2E_SEED, 0).address)
        sys.exit(0)

    from shipsafe_agent.main import build_agent  # noqa: E402
    from shopper_bot import build  # noqa: E402

    shipsafe = build_agent(seed=E2E_SEED, mailbox=False, port=8010)
    bureau = Bureau(port=8010, endpoint=["http://127.0.0.1:8010/submit"])
    bureau.add(shipsafe)
    bureau.add(build(shipsafe.address, sys.argv[1:] or ["example.com"], endpoint=False))
    bureau.run()
