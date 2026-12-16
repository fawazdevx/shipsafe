"""Connect the running agent to its Agentverse mailbox and publish its profile.

This does what the Agent Inspector's "Connect → Mailbox" button does: it calls the agent's own local /connect
endpoint with your Agentverse API key; the agent proves its identity to Agentverse with its seed and registers.
The key is sent only to the local agent (and from there to Agentverse), never printed.

Run while the agent is running:  uv run python -m shipsafe_agent.connect
"""

from __future__ import annotations

import sys

import httpx

from .config import settings


def main() -> int:
    cfg = settings()
    if not cfg.agentverse_api_key:
        print("AGENTVERSE_API_KEY is missing. Set it in agent/.env.", file=sys.stderr)
        return 2
    url = f"http://127.0.0.1:{cfg.port}/connect"
    try:
        r = httpx.post(url, json={"user_token": cfg.agentverse_api_key, "agent_type": "mailbox"}, timeout=60)
    except httpx.HTTPError as e:
        print(f"Could not reach the agent at {url}. Is it running? ({type(e).__name__})", file=sys.stderr)
        return 1
    try:
        body = r.json()
    except ValueError:
        body = {"detail": r.text[:300]}
    if r.status_code == 200 and body.get("success"):
        print("Connected: the agent is registered on Agentverse with a mailbox.")
        return 0
    print(f"Registration failed (HTTP {r.status_code}): {body.get('detail') or body}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
