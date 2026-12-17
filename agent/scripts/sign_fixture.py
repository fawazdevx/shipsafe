"""Print a signature fixture made by uagents' own Identity, for the backend's signature tests.

Uses a throwaway test seed, never the agent's real seed.
"""

import hashlib
import json

from uagents_core.identity import Identity

ident = Identity.from_seed("shipsafe signature test fixture, not a real agent", 0)
digest = hashlib.sha256(b"shipsafe fixture").digest()
print(json.dumps({"address": ident.address, "digest": digest.hex(), "signature": ident.sign_digest(digest)}))
