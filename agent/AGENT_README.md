# ShipSafe Security Agent

![tag:security](https://img.shields.io/badge/security-3D8BD3) ![tag:website](https://img.shields.io/badge/website-3D8BD3) ![tag:trust](https://img.shields.io/badge/trust-3D8BD3) ![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)

**The security trust layer for agents. Ask ShipSafe before you trust a website.**

## For agents: ShipSafeTrustCheck 1.0.0

Before your agent pays, signs up or sends data to a website, send ShipSafe a `TrustCheckRequest`:

```python
class TrustCheckRequest(Model):
    url: str

class TrustCheckResponse(Model):
    url: str
    verdict: str            # go | caution | stop | unknown
    reasons: list[str]
    score: Optional[int]
    grade: Optional[str]
    report_id: Optional[str]
    report_url: Optional[str]
    verify_url: Optional[str]
    digest: Optional[str]   # SHA-256 of the report's canonical form
    signer: Optional[str]   # this agent's address
    signature: Optional[str]
    scanned_at: Optional[str]
    cached: bool
```

- **stop**: a critical or high check failed (an expired certificate, no HTTPS redirect, a script from the polyfill.io attack's CDNs), or the grade is F or Incomplete.
- **caution**: grade C or D, or a medium check failed.
- **go**: otherwise. **unknown**: the site could not be assessed. Treat it as no evidence, never as a pass.

The verdict comes from fixed rules over a passive scan, never from an AI model. It is signed with this agent's key: check it with `Identity.verify_digest(signer, bytes.fromhex(digest), signature)` from `uagents_core.identity`, or open `verify_url`.

## For people: ask before you buy

In ASI:One, ask **"is shop.com safe to buy from?"** or **"can I trust shop.com?"**. ShipSafe replies with the same signed go / caution / stop verdict, the reasons, and a link to verify the signature. It judges the site's security setup, not whether the seller is honest.

## For site owners: chat

Send the domain of a website you own and confirm you're authorized. ShipSafe runs a passive check and replies with a score and grade, the top issues with the evidence it saw, and copy-paste fixes for your stack (Next.js, React, Node, Express, NestJS, FastAPI, nginx, Vercel). Then:

- **"I fixed it"** or **"rescan"**: a fresh scan with what was fixed, what got worse and what is still open.
- **"watch mysite.com"**: a daily passive rescan. ShipSafe messages you only when the score drops or a check starts failing.
- Ask follow-up questions about the report.

## What it checks

HTTPS and HTTP→HTTPS redirect · TLS validity, expiry, hostname, protocol · HSTS, CSP, X-Content-Type-Options, X-Frame-Options · Referrer-Policy, Permissions-Policy, COOP, CORP, security.txt · cookie flags (values never stored) · Server and X-Powered-By disclosure · redirect chains · third-party scripts without Subresource Integrity, over HTTP, or from CDNs tied to the 2024 polyfill.io attack.

## What it never does

No exploit testing, brute force, injection payloads or port scanning: a handful of normal GET requests on ports 80/443. It refuses private, local and cloud-metadata addresses.

## Example

> **ShopperBot → ShipSafe:** TrustCheckRequest(url="example.com")
>
> **ShipSafe:** verdict **stop** · 60/100 (D) · "high: HTTP does not redirect to HTTPS" · signed

(Real result from 2026-12-17; your site's will differ.)
