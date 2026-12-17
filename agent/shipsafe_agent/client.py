"""HTTP client for the ShipSafe API. The agent never scans anything itself: every check runs in the backend scanner."""

from __future__ import annotations

import asyncio
import os
import time
from typing import Any

import httpx


class ApiError(Exception):
    """An error the API returned, or a transport failure (code "unreachable")."""

    def __init__(self, code: str, message: str, status: int = 0):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


class ShipSafeClient:
    def __init__(self, base_url: str, *, timeout: float = 15.0, transport: httpx.AsyncBaseTransport | None = None,
                 internal_token: str | None = None):
        self._http = httpx.AsyncClient(base_url=base_url, timeout=timeout, transport=transport,
                                       headers={"User-Agent": "ShipSafe-Agent/1.1"})
        # Shared with the API inside the container (deploy/start.sh); lets the API rate-limit per chat user.
        self._token = internal_token if internal_token is not None else os.environ.get("SHIPSAFE_INTERNAL_TOKEN", "")

    async def aclose(self) -> None:
        await self._http.aclose()

    def _for(self, user: str | None) -> dict[str, str]:
        if not user or len(self._token) < 24:
            return {}
        return {"Authorization": f"Bearer {self._token}", "X-ShipSafe-Client": user[:120]}

    async def _call(self, method: str, path: str, *, user: str | None = None, **kw: Any) -> dict[str, Any]:
        kw["headers"] = {**kw.get("headers", {}), **self._for(user)}
        try:
            r = await self._http.request(method, path, **kw)
        except httpx.TimeoutException as e:
            raise ApiError("timeout", "The ShipSafe API did not answer in time.") from e
        except httpx.HTTPError as e:
            raise ApiError("unreachable", "The ShipSafe API is unreachable.") from e
        try:
            data = r.json()
        except ValueError:
            data = {}
        if r.status_code >= 400:
            err = data.get("error") if isinstance(data, dict) else None
            if isinstance(err, dict):
                raise ApiError(str(err.get("code", "error")), str(err.get("message", "Request failed.")), r.status_code)
            raise ApiError("error", f"The ShipSafe API returned HTTP {r.status_code}.", r.status_code)
        return data if isinstance(data, dict) else {}

    async def health(self) -> dict[str, Any]:
        return await self._call("GET", "/api/v1/health")

    async def start_scan(self, url: str, *, fresh: bool = False, user: str | None = None) -> dict[str, Any]:
        # authorized=True is sent only after the user replied YES to the explicit authorization prompt.
        return await self._call("POST", "/api/v1/scan", json={"url": url, "authorized": True, "fresh": fresh}, user=user)

    async def scan_status(self, scan_id: str) -> dict[str, Any]:
        return await self._call("GET", f"/api/v1/scan/{scan_id}")

    async def wait(self, scan_id: str, *, timeout: float = 90.0, interval: float = 1.5) -> dict[str, Any]:
        """Poll until the scan is done or failed. Raises ApiError("timeout") past the deadline."""
        deadline = time.monotonic() + timeout
        while True:
            st = await self.scan_status(scan_id)
            # The API reports a failed scan as "error"; "failed" is accepted too.
            if st.get("status") in ("done", "error", "failed"):
                return st
            if time.monotonic() >= deadline:
                raise ApiError("timeout", "The assessment is taking longer than expected.")
            await asyncio.sleep(interval)

    async def report(self, report_id: str) -> dict[str, Any]:
        return await self._call("GET", f"/api/v1/report/{report_id}")

    async def analyze(self, report_id: str, stack: str | None) -> dict[str, Any]:
        return await self._call("POST", f"/api/v1/report/{report_id}/analyze",
                                json={"stack": stack} if stack else {}, timeout=75.0)

    async def ask(self, report_id: str, question: str, history: list[dict[str, str]]) -> dict[str, Any]:
        return await self._call("POST", f"/api/v1/report/{report_id}/ask",
                                json={"question": question, "history": history}, timeout=75.0)

    async def trust(self, url: str, *, user: str | None = None) -> dict[str, Any]:
        return await self._call("POST", "/api/v1/trust", json={"url": url}, user=user, timeout=90.0)

    async def digest(self, report_id: str) -> dict[str, Any]:
        return await self._call("GET", f"/api/v1/report/{report_id}/digest")

    async def attest(self, report_id: str, signer: str, signature: str) -> dict[str, Any]:
        return await self._call("POST", f"/api/v1/report/{report_id}/attestation", json={"signer": signer, "signature": signature})

    async def diff(self, from_id: str, to_id: str) -> dict[str, Any]:
        return await self._call("GET", "/api/v1/diff", params={"from": from_id, "to": to_id})
