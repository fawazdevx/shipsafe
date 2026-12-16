# ShipSafe

**Don't just ship fast. Ship securely.**

ShipSafe scans a website you own for security configuration weaknesses and gives you practical, evidence-backed fixes for your stack. A deterministic scanner decides every result; an open model on Nebius Token Factory explains, prioritizes and writes the fixes.

Built for **Merry Shipmas 2026**: Fetch.ai main challenge ("Get Your Agent Hired") and the Nebius power-up ("Run on Open Models").

## Status

| Part | State |
|---|---|
| Scanner engine (HTTPS, TLS, headers, policies, cookies, disclosure, redirects) | ✅ Built, 111 backend tests passing, verified on live sites |
| SSRF protection (pinned IPs, per-hop validation, limits) | ✅ Built and tested |
| Scoring and reports | ✅ Built, documented below |
| HTTP API | ✅ Built and tested |
| Nebius AI analyst | ✅ Built and tested with a fake model; ⏳ live inference not yet run (needs `NEBIUS_API_KEY`) |
| Web app | ✅ Built, production build passes; ⏳ browser screenshots not yet captured |
| Fetch.ai agent (ACP, Agentverse, ASI:One) | ⏳ Not built yet (see [Fetch.ai agent](#fetchai-agent)) |
| Public deploy and GitHub repo | ⏳ Not done |

## The problem

AI coding tools let anyone ship an app in an afternoon. The security configuration is the part that gets skipped: no HSTS, a session cookie without `Secure`, an HTTP endpoint that never redirects, an expired certificate. Small teams rarely have a security engineer to catch these before launch.

## How it works

```
user / ASI:One  ->  ShipSafe API  ->  scanner (deterministic)  ->  report
                                         |
                                         +->  Nebius open model  ->  explanations + fixes
```

1. **Validate.** The target must be a public `http`/`https` domain on port 80 or 443. Every DNS answer is checked; any private, loopback, link-local, CGNAT, multicast, reserved or cloud-metadata address rejects the target.
2. **Scan.** The scanner connects to the validated IP directly (pinned), with the hostname as TLS SNI and `Host`, so DNS rebinding cannot redirect the connection. Redirects are followed by hand, up to 5 hops, and every hop is validated again.
3. **Report.** Each check returns a structured finding with the evidence it observed. Scores come from fixed weights.
4. **Explain.** The AI analyst receives only the scanner's findings. Its output is filtered to finding ids that exist in the report, so it cannot invent, remove or re-grade a finding. If Nebius is unavailable, a labelled deterministic fallback is returned.

## Repository layout

```
backend/                 Bun + TypeScript API and scanner
  src/scanner/           target.ts (SSRF boundary), http.ts (pinned client),
                         tls.ts, headers.ts (headers + policies), cookies.ts,
                         disclosure.ts, transport.ts (HTTPS + redirects),
                         scoring.ts, orchestrator.ts, types.ts
  src/analyst/           analyst.ts (Nebius), snippets.ts (stack config)
  src/service.ts         jobs, rate limits, concurrency, dedup, SQLite store
  src/server.ts          HTTP API (Bun.serve)
  scripts/scan.ts        CLI scan
  scripts/nebius-smoke.ts live Nebius check
  tests/                 bun test suites
frontend/                Next.js 16 + Tailwind web app
ISA.md                   ideal-state criteria and decisions
DEMO.md                  3-5 minute demo script
```

## Supported checks

| Category | Checks |
|---|---|
| HTTPS | HTTPS available; HTTP→HTTPS redirect (permanent vs temporary); no HTTPS→HTTP downgrade |
| TLS | trusted chain; expiry (expired, <14 d, <30 d); hostname match; negotiated TLS version; issuer |
| Headers | Strict-Transport-Security, Content-Security-Policy, X-Content-Type-Options, X-Frame-Options / CSP frame-ancestors. Missing and misconfigured are separate findings. |
| Policies | Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, security.txt |
| Cookies | Secure, HttpOnly, SameSite, lifetime. Values are dropped at parse time and never stored. |
| Disclosure | Server version, X-Powered-By, other platform/version headers |
| Redirects | chain length, loops, private/blocked destinations, cross-domain hops |

Every finding has: id, category, title, severity, status, description, evidence, impact, recommendation, remediation, confidence.

## Scoring

Deterministic: the same findings always give the same score. Source: `backend/src/scanner/scoring.ts`, also served at `GET /api/v1/scoring`.

| Category | Weight |
|---|---:|
| HTTPS | 15 |
| TLS and certificates | 20 |
| Security headers | 25 |
| Cookies | 15 |
| Information disclosure | 10 |
| Security policies | 10 |
| Redirects | 5 |

1. Each check is worth points by the severity of failing it: critical 10, high 6, medium 3, low 1, info 0.
2. In a category, a pass earns full points, a warning half, a fail none. Category score = earned / possible.
3. Overall score = weighted mean of the assessed categories.
4. `not_assessed` is never a pass: it lowers **coverage**. `not_applicable` (e.g. no cookies set) is left out.
5. Any failed critical check caps the score at **40**.
6. Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, else F. Coverage under 60% gives **Incomplete**.

## Running locally

Requires [Bun](https://bun.sh) 1.4+.

```bash
# API (port 8787)
cd backend
cp .env.example .env          # add NEBIUS_API_KEY to enable the AI analyst
bun install
bun run start

# Web app (port 3000)
cd ../frontend
cp .env.example .env.local    # NEXT_PUBLIC_API_URL=http://localhost:8787
bun install
bun run dev
```

Scan from the command line:

```bash
cd backend
bun run scan example.com          # summary
bun run scan example.com --json   # full report
```

## Configuring Nebius

1. Create a key at Nebius Token Factory and put it in `backend/.env` as `NEBIUS_API_KEY`.
2. Optionally set `NEBIUS_MODEL`. If unset, ShipSafe calls `GET /v1/models` and picks the first available of Llama 3.3 70B, Qwen3, DeepSeek V3, gpt-oss-120b.
3. Prove live inference: `bun run nebius:smoke example.com` (lists the account's models, scans, analyzes, exits 0 only if the answer came from Nebius).

The base URL is `https://api.tokenfactory.nebius.com/v1` (OpenAI-compatible `chat/completions`). The analyst is used for: explaining findings, prioritizing fixes, stack-specific remediation (Next.js, React, Node.js, Express, NestJS, FastAPI, Nginx, Vercel) and answering questions about a finished report.

## API

| Method | Path | Notes |
|---|---|---|
| POST | `/api/v1/scan` | `{ "url": "example.com", "authorized": true }` → `202 { scanId }`. Refuses without `authorized: true`. |
| GET | `/api/v1/scan/{id}` | `queued` / `running` / `done` / `error` |
| GET | `/api/v1/report/{id}` | full report |
| POST | `/api/v1/report/{id}/analyze` | `{ "stack": "nextjs" }` → AI analysis (cached per stack) |
| POST | `/api/v1/report/{id}/ask` | `{ "question": "...", "history": [] }` |
| GET | `/api/v1/health` | scanner version, Nebius configured, queue |
| GET | `/api/v1/scoring` | weights and rules |

Limits: 5 scans/minute and 30/hour per client; 3 concurrent scans, 20 queued; the same target within 60 s returns the existing scan; 8 s timeouts; 512 KB response cap; 16 KB request bodies.

## Fetch.ai agent

**Not built yet.** The plan is a `ShipSafe Security Agent` on Fetch.ai uAgents that speaks the Agent Chat Protocol (`AgentChatProtocol` 0.3.0: `ChatMessage` / `ChatAcknowledgement`, verified against `uagents-core` 0.4.4), runs as a mailbox agent registered on Agentverse, and calls this API:

1. Acknowledge every message.
2. Find a domain in the message → ask for explicit authorization ("Reply YES to authorize the assessment of X").
3. On YES → `POST /api/v1/scan`, tell the user it started, poll, then reply with score, coverage, counts, the top findings with evidence, prioritized fixes (Nebius) and the report link.
4. Follow-up questions → `POST /api/v1/report/{id}/ask`.
5. Errors (invalid domain, blocked address, timeout, API down, AI down, duplicate request) each get a plain reply.

It is blocked on one decision: uAgents is Python-only, and this workspace's tooling currently refuses new Python files. Once that is resolved, registration is `uagents_core.utils.registration.register_chat_agent` (needs `AGENTVERSE_API_KEY` and the agent seed) or the Agent Inspector "Connect" flow for a mailbox agent. The agent name and address will be listed here after registration.

### Using ShipSafe through ASI:One (once published)

Ask ASI:One: *"Find an agent that can check whether my website is secure."* Pick **ShipSafe Security Agent**, give your domain, reply **YES** to authorize, and read the results in the chat.

## Testing

```bash
cd backend && bun test      # scanner, SSRF, scoring, analyst, API (111 tests)
cd frontend && bun test tests   # client validation (12 tests)
cd frontend && bun run build
```

Scanner safety is tested with mocked resolvers and transports (private IPs, IPv4-mapped IPv6, NAT64, metadata addresses, DNS rebinding, redirects to internal hosts, redirect depth and loops) and with local socket fixtures for timeouts, response-size limits, Host header and cookie non-forwarding.

## Limitations

- A passive, preliminary configuration assessment. Not a penetration test, and not a guarantee of security.
- Only the entered page, its redirects and `/.well-known/security.txt` are requested.
- Cookies set after login or by JavaScript are not visible.
- TLS: the negotiated version is reported; ciphers and older protocol versions are not enumerated.
- No application-level testing (XSS, SQL injection, auth, business logic).
- When HTTPS fails on a bad certificate, header checks are marked not assessed rather than read over an untrusted connection.
- Scan jobs live in memory; finished reports persist in SQLite.
