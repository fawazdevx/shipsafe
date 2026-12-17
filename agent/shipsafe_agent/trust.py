"""ShipSafe TrustCheck: a typed protocol other agents call before they act on a website (ISC-37).

The verdict comes from the API's deterministic rules (stop / caution / go), never from a model. Each answer carries
the report's digest and ShipSafe's signature over it, so the caller can check it on /verify/<report id>.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from uagents import Model, Protocol

from .client import ApiError

PROTOCOL_NAME = "ShipSafeTrustCheck"
PROTOCOL_VERSION = "1.0.0"


class TrustCheckRequest(Model):
    url: str


class TrustCheckResponse(Model):
    url: str
    verdict: str  # go | caution | stop | unknown
    reasons: list[str]
    score: Optional[int] = None
    grade: Optional[str] = None
    report_id: Optional[str] = None
    report_url: Optional[str] = None
    verify_url: Optional[str] = None
    digest: Optional[str] = None
    signer: Optional[str] = None
    signature: Optional[str] = None
    scanned_at: Optional[str] = None
    cached: bool = False


def trust_protocol() -> Protocol:
    return Protocol(name=PROTOCOL_NAME, version=PROTOCOL_VERSION)


Signer = Callable[[str], tuple[str, str]]


async def trust_check(api: Any, url: str, *, sign: Signer | None, web_url: str = "", user: str | None = None) -> TrustCheckResponse:
    url = (url or "").strip()
    if not url:
        return TrustCheckResponse(url=url, verdict="unknown", reasons=["no url given"])
    try:
        r = await api.trust(url, user=user)
    except ApiError as e:
        return TrustCheckResponse(url=url, verdict="unknown", reasons=[e.message])

    report_id = r.get("reportId")
    att = r.get("attestation") or None
    signer = att.get("signer") if att else None
    signature = att.get("signature") if att else None
    if report_id and not att and sign and r.get("digest"):
        try:
            signer, signature = sign(str(r["digest"]))
            await api.attest(report_id, signer, signature)
        except Exception:  # unsigned is reported as unsigned, never as signed
            signer = signature = None

    return TrustCheckResponse(
        url=url,
        verdict=str(r.get("verdict", "unknown")),
        reasons=[str(x) for x in r.get("reasons", [])][:10],
        score=r.get("score"),
        grade=r.get("grade"),
        report_id=report_id,
        report_url=f"{web_url}/report/{report_id}" if web_url and report_id else None,
        verify_url=f"{web_url}/verify/{report_id}" if web_url and report_id and signature else None,
        digest=r.get("digest"),
        signer=signer,
        signature=signature,
        scanned_at=r.get("scannedAt"),
        cached=bool(r.get("cached")),
    )
