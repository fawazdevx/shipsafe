"""Settings from the environment, with agent/.env loaded first when present.

Secrets (AGENT_SEED_PHRASE, AGENTVERSE_API_KEY) are read here and never logged.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

AGENT_DIR = Path(__file__).resolve().parent.parent


def load_dotenv(path: Path = AGENT_DIR / ".env") -> None:
    """Minimal KEY=VALUE loader. Existing environment variables win."""
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().removeprefix("export ").strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def with_scheme(raw: str) -> str:
    """A bare host (ship-safe.netlify.app) gets https://, so report links in replies are clickable."""
    v = raw.strip().rstrip("/")
    if not v or v.lower().startswith(("http://", "https://")):
        return v
    return f"https://{v}"


@dataclass(frozen=True)
class Settings:
    seed: str
    agentverse_api_key: str
    api_url: str
    web_url: str
    port: int
    name: str
    handle: str | None

    @property
    def has_seed(self) -> bool:
        return len(self.seed) >= 16


def settings() -> Settings:
    load_dotenv()
    return Settings(
        seed=os.environ.get("AGENT_SEED_PHRASE", ""),
        agentverse_api_key=os.environ.get("AGENTVERSE_API_KEY", ""),
        api_url=os.environ.get("SHIPSAFE_API_URL", "http://localhost:8787").rstrip("/"),
        web_url=with_scheme(os.environ.get("SHIPSAFE_WEB_URL", "")),
        port=int(os.environ.get("AGENT_PORT", "8001")),
        name=os.environ.get("AGENT_NAME", "ShipSafe Security Agent"),
        handle=os.environ.get("AGENT_HANDLE") or None,
    )
