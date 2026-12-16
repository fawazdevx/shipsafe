# ShipSafe Security Agent

![tag:security](https://img.shields.io/badge/security-3D8BD3) ![tag:website](https://img.shields.io/badge/website-3D8BD3) ![tag:innovationlab](https://img.shields.io/badge/innovationlab-3D8BD3)

**Passive website security assessment for developers who just shipped.**

Send ShipSafe the domain of a website you own. After you confirm you're authorized to assess it, ShipSafe runs a real, passive configuration check and replies with:

- a score and grade from fixed, documented weights, plus how much of the site could be assessed
- the top issues, each with the evidence the scanner actually saw
- a prioritized fix plan and copy-paste config for your stack (Next.js, React, Node, Express, NestJS, FastAPI, nginx, Vercel)
- answers to follow-up questions about the report

## What it checks

HTTPS availability and HTTP→HTTPS redirect · TLS certificate validity, expiry, hostname and protocol · HSTS, CSP, X-Content-Type-Options, X-Frame-Options · Referrer-Policy, Permissions-Policy, COOP, CORP, security.txt · cookie Secure, HttpOnly, SameSite and lifetime (values never stored) · Server and X-Powered-By disclosure · redirect chains.

## What it never does

No exploit testing, brute force, injection payloads or port scanning. It sends a handful of normal GET requests on ports 80/443. It refuses private, local and cloud-metadata addresses. The AI explains findings; it never decides whether a check passed.

## Example

> **You:** Check the security of example.com, it's built with Next.js
>
> **ShipSafe:** Reply YES to confirm you're authorized to assess example.com…
>
> **You:** YES
>
> **ShipSafe:** Score 60/100 (D) · coverage 100% … Top issues: HTTP is not redirected to HTTPS, missing Strict-Transport-Security, missing Content-Security-Policy …

(That is the real result of a ShipSafe assessment of example.com on 2026-12-15; your site's result will differ.)
