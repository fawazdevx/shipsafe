---
project: ShipSafe
phase: climbing
progress: 43/50
isa_format: lean
principal_stated_goal: "Build and ship ShipSafe, a functional AI-powered website security assessment agent ... that can be hired and used directly through ASI:One." (full spec pasted 2026-12-15, Merry Shipmas 2026 · Fetch.ai Main Challenge + Nebius Power-Up)
---

# ShipSafe — ISA

## Ideal State

**L3.** Before a person or an AI agent trusts a website, ShipSafe gives a passive, evidence-backed security verdict, signed so anyone can verify it: in ASI:One for owners, through a typed protocol for other agents, and continuously for the sites owners ask it to watch.

**L2.** ShipSafe is the security trust layer agents consult before acting on a website (direction set 2026-12-16; the principal said yes to features 1–5).
- Other agents call a typed TrustCheck protocol and get go/caution/stop from deterministic rules, never from AI.
- Every verdict is signed with the agent's Fetch.ai identity and verifiable on a public page.
- Owners close the loop: fix, rescan, see the diff; or let ShipSafe watch and message them when something gets worse.
- The original base holds:
- Every finding comes from a deterministic check with the evidence it saw; the AI explains, never decides.
- The scanner cannot be turned against internal networks (SSRF-safe by construction: validate, pin, re-validate every hop).
- The same engine runs from ASI:One (Fetch.ai agent, Agent Chat Protocol) and from the web app.
- Nebius Token Factory's open model ranks and explains real findings; when it is missing or fails, the report still stands.

**L1.** See the pasted master spec (sections 1–16). Euphoric surprise: the founder pastes a domain into ASI:One and, a few seconds later, gets a short, correct, prioritized list with copy-paste config for the stack they actually run.

## Vision

A shopping agent asks ShipSafe about a checkout page, gets `stop` with the real evidence and a signature a judge can verify, and refuses to continue, all live in two minutes.

Original vision: 
A judge watches the agent actually connect to a real site, sees a real missing header with its real response evidence, and sees a Next.js snippet that fixes it.

## Criteria

### F1 Scanner engine (`backend/src/scanner/`)
- [x] ISC-1 Only http/https URLs on ports 80/443 with a DNS hostname are accepted; userinfo, IP-literal private hosts, localhost and bad ports are rejected. Falsifier: `bun test target` case passes an unsafe URL.
- [x] ISC-2 Every resolved address is checked; any private, loopback, link-local, CGNAT, multicast, reserved or metadata address rejects the target. Falsifier: resolver stub returning 169.254.169.254 / 10.0.0.1 / ::1 / ::ffff:127.0.0.1 is accepted.
- [x] ISC-3 Connections go to the validated IP (pinned) with the original hostname for SNI and Host, so a second DNS answer cannot redirect the connection (rebinding). Falsifier: test where resolver answers public then private shows a connection to the private IP.
- [x] ISC-4 Every redirect hop is re-validated and depth is capped at 5. Falsifier: a mocked redirect to an internal host is followed.
- [x] ISC-5 Connect/response timeouts and a response size cap are enforced. Falsifier: slow / huge local fixture is not cut off.
- [x] ISC-6 Checks exist for HTTPS availability, HTTP→HTTPS redirect, downgrade redirects, TLS chain validity, expiry, hostname match, protocol version, issuer, 4 core headers (HSTS, CSP, XCTO, XFO), 4 policy headers (Referrer, Permissions, COOP, CORP), cookie Secure/HttpOnly/SameSite/lifetime, Server/X-Powered-By disclosure, redirect chain length/loops/cross-origin. Falsifier: fixture-driven unit test per check.
- [x] ISC-7 Missing and misconfigured headers produce different findings. Falsifier: test with `X-Content-Type-Options: sniff` reports "missing".
- [x] ISC-8 Cookie values never appear in any finding, report or log. Falsifier: test asserts the secret cookie value is absent from the serialized report.
- [x] ISC-9 Every finding carries id, category, title, severity, status, description, evidence, impact, recommendation, remediation, confidence. Falsifier: schema test.

### F2 Scoring and report
- [x] ISC-10 Score is deterministic from findings with documented weights (https 15, tls 20, headers 25, cookies 15, disclosure 10, policies 10, redirects 5). Falsifier: same findings, different score.
- [x] ISC-11 Not-assessed checks never count as passed; coverage is reported and a report under 60% coverage gets grade "Incomplete". Falsifier: test.
- [x] ISC-12 Any failed critical check caps the score at 40. Falsifier: test.

### F3 API (`backend/src/server.ts`)
- [x] ISC-13 POST /api/v1/scan refuses without `authorized: true`. Falsifier: test.
- [x] ISC-14 GET /api/v1/scan/{id}, GET /api/v1/report/{id}, GET /api/v1/health work. Falsifier: test.
- [x] ISC-15 Per-client rate limit, global concurrency cap and duplicate-target reuse within 60 s. Falsifier: test.

### F4 Nebius analyst
- [ ] ISC-16 Uses OpenAI-compatible Token Factory at `https://api.tokenfactory.nebius.com/v1` with `NEBIUS_API_KEY`/`NEBIUS_MODEL`. Falsifier: grep + live call (needs key).
- [x] ISC-17 Model output referencing finding ids not in the report is dropped; model never changes status/severity. Falsifier: test with a fake client returning an invented id.
- [x] ISC-18 Missing key, network failure or invalid JSON returns a labelled deterministic fallback. Falsifier: test.
- [x] ISC-19 Website-supplied text is passed as quoted data under an instruction that it is untrusted. Falsifier: prompt test.
- [ ] ISC-20 Live Nebius inference verified on the configured account. Falsifier: blocked until `NEBIUS_API_KEY` exists.

### F5 Fetch.ai agent
- [x] ISC-21 Agent speaks AgentChatProtocol 0.3.0 (ChatMessage/ChatAcknowledgement) and acknowledges every message. Evidence: chat_probe 2026-12-16, acks=2 for 2 messages.
- [x] ISC-22 Agent asks for explicit authorization before scanning and runs the real scanner after it. Evidence: pytest auth-flow tests; chat_probe got the prompt, then the real example.com report.
- [x] ISC-23 Agent handles invalid domains, timeouts, backend down, AI down, duplicate requests. Evidence: `cd agent && uv run pytest -q` 30/30.
- [x] ISC-24 Agent registered on Agentverse and discoverable in ASI:One. Evidence: Almanac `active` mailbox with chat protocol; 2026-12-16 15:05 the principal ran the full flow inside ASI:One (@address → YES → real example.com report 60/D, id aa01f4d7…). Natural-language search ranking not tested.

### F6 Web app (`frontend/`)
- [x] ISC-25 Landing page with the spec's headline, checks, how-it-works, agent section, FAQ; no invented stats, logos or testimonials.
- [ ] ISC-26 Scanner flow: URL → authorization checkbox → progress → real report with score, counts, categories, severity filter, evidence, copyable remediation, AI analyst Q&A.
- [ ] ISC-27 Usable at 390 px and 1440 px widths. Falsifier: browser capture.
- [x] ISC-31 Every text/background pair in the theme meets WCAG AA (4.5:1 body text). Evidence: `bun frontend/scripts/contrast.ts` 68/68 pass (dark and light).
- [x] ISC-32 The hero animation shows only data from a real report (example.com, 2026-12-16), opens on a readable result frame, pauses offscreen, has pause/replay, and renders a still under reduced motion. Evidence: code (`ScanFilm.tsx`), SSR HTML contains the result frame; browser playback not yet captured.

### F8 Third-party scripts (`backend/src/scanner/scripts.ts`)
- [x] ISC-33 The scanner reads the final HTTPS page it already fetched and lists every third-party `<script src>` (different registrable domain), sending no extra request. Falsifier: fixture with 2 first-party and 3 third-party scripts lists exactly the 3; request count unchanged. Evidence: `tests/scripts.test.ts` lists exactly 3 of 5; live github.com lists 5 with no extra request.
- [x] ISC-34 Third-party scripts without `integrity` produce one warning naming each; all with SRI pass; no third-party scripts is not_applicable. Falsifier: unit tests. Evidence: scripts.test.ts SRI/none cases.
- [x] ISC-35 A script from a domain tied to the 2024 polyfill.io operator (polyfill.io, bootcdn.net, bootcss.com, staticfile.net, staticfile.org; Sansec) fails critical; an http:// script on an https page fails high. Falsifier: unit tests. Evidence: scripts.test.ts polyfill/bootcdn/staticfile + http cases.
- [x] ISC-36 The new `scripts` category (weight 10) leaves the score of a site with no third-party scripts unchanged. Falsifier: example.com fixture score before and after. Evidence: scripts.test.ts score-equality test; live example.com still 60/D on 2026-12-17.

- [x] ISC-49 Peer testers can run a live scan with one click and no ownership confirmation, limited to the public demo hosts (example.com, github.com, expired.badssl.com), as a visitor scan under the trust rate limit; any other host still needs the confirmation. Falsifier: tests. Evidence: trust_api.test.ts one-click demo scans (3 demo hosts 202; shop.example, a look-alike host and an unconfirmed scan 400 with 0 scans run); local API 2026-12-18 demo example.com -> 60/D, shop.com -> not_a_demo_target.
- [x] ISC-50 The site can be embedded only by origins listed in FRAME_ANCESTORS (https, no wildcard-all), and with none listed it sends frame-ancestors 'none' and X-Frame-Options DENY. Falsifier: tests plus served headers. Evidence: frontend tests/frame.test.ts; built server 2026-12-18 with the variable set -> frame-ancestors 'self' https://tester.example.com and no XFO; unset -> 'none' + DENY.

### F9 Trust oracle
- [x] ISC-37 The agent publishes a typed TrustCheck protocol (request: url; response: verdict, score, grade, reasons, report id, report URL, signature) on Agentverse beside chat. Falsifier: probe agent sends TrustCheckRequest through Agentverse and gets a response. Status: protocol + handler built and unit-tested; local Bureau e2e passed; the run through Agentverse is owed after the Railway agent is back up.
- [x] ISC-38 The verdict is a pure function of the report: stop on any failed critical/high or grade F/Incomplete, caution on grade C/D or any failed medium, go otherwise. Falsifier: table test. Evidence: backend/tests/trust.test.ts verdict table (8 cases).
- [x] ISC-48 In chat (ASI:One), a visitor question naming a site ("is shop.com safe to buy from?", "can I trust x.com", "trust check x.com") gets the same signed trust verdict as ShipSafeTrustCheck, with no ownership YES, a plain statement that it judges security setup and not seller honesty, a verify link when signed, and `unknown` stated as no evidence; an owner request ("check x.com") still asks for authorization. Falsifier: conversation tests for each phrasing, the owner path, unknown, and unsigned (no signature claim). Evidence: 5 tests in agent/tests/test_trust_features.py (55/55 pass); scripts/chat_trust_probe.py against the live Railway API 2026-12-17: "@agent1qt0… is example.com safe to buy from?" -> STOP 60/D with reason, no YES asked; "can I trust github.com?" -> GO 95/A. Owed: the same question in ASI:One after redeploy.
- [x] ISC-39 Trust checks reuse a report under 1 h old, else run one fresh passive scan; failures return verdict `unknown` with the reason, never a guess. Falsifier: tests. Evidence: tests/trust_api.test.ts reuse within 1 h (1 scan for 2 calls), failing scan -> unknown with ECONNREFUSED.

### F10 Signed attestations
- [x] ISC-40 Each report has a canonical digest over (id, target, finishedAt, scannerVersion, score, grade, sorted finding id/status/severity). Falsifier: same report same digest; one status changed, different digest. Evidence: trust.test.ts digest stable under reorder/rewording, changes on one status.
- [x] ISC-41 The agent signs the digest with its identity key; the API stores it only if it verifies against the agent address. Falsifier: tampered signature or another address is refused. Evidence: signature made by uagents_core Identity verifies in TS (sign_fixture.py); wrong digest 400, other signer 403; local e2e 2026-12-17: 3 live reports signed and stored, /attestation valid=true.
- [ ] ISC-42 `/verify/:id` on the web app shows signer address, digest and a live verification result; `/api/v1/badge/:host.svg` shows the latest signed grade or "not assessed", never an unsigned grade. Falsifier: tests. Status: badge tested (signed grade vs not assessed); /verify page builds and serves; not yet seen in a browser.

### F11 Fix and prove
- [x] ISC-43 A deterministic diff of two reports lists fixed, new and still-failing findings plus the score change. Falsifier: unit test. Evidence: trust.test.ts diff; trust_api.test.ts fresh rescan + /api/v1/diff.
- [x] ISC-44 "rescan" / "I fixed it" in chat runs a fresh scan of the last target (no 60 s reuse) and replies with the diff. Falsifier: conversation test. Evidence: agent tests/test_trust_features.py test_i_fixed_it_runs_a_fresh_scan_and_shows_the_diff.

### F12 Watch
- [ ] ISC-45 "watch <site>" (after authorization) stores a watch, at most 3 per sender; "stop watching" removes it; watches survive restart. Falsifier: tests. Status: add/limit/stop tested; persistence uses ctx.storage (agent data file), which Railway wipes on redeploy unless a volume is mounted.
- [x] ISC-46 Watched sites are rescanned on an interval (default 24 h, never under 1 h) and the owner is messaged only when the score drops or a new fail appears. Falsifier: tests with fake reports. Evidence: test_watch_alerts_only_when_it_got_worse, quiet on failed checks, interval floor 1 h.

### F13 Demo agent
- [x] ISC-47 A ShopperBot agent asks ShipSafe TrustCheck before a checkout and prints proceed/refuse with the signed verdict. Falsifier: run against a good and a bad site. Evidence: 2026-12-17 local Bureau run: example.com=stop (HTTP no redirect), github.com=go, expired.badssl.com=stop; ShopperBot verified each signature with Identity.verify_digest.

### F7 Ship
- [x] ISC-28 README covers architecture, checks, scoring, env vars, running, agent publishing, ASI:One usage, limitations, tests.
- [x] ISC-29 Demo script (3–5 min) exists.
- [ ] ISC-30 Public HTTPS deploy + public GitHub repo. Falsifier: blocked on principal's go-ahead (P6/P7).

## Anti-criteria
- [x] ANTI-1 No intrusive testing: no payload injection, brute force, port scanning beyond 80/443, or more than a handful of GETs per scan.
- [x] ANTI-2 AI never decides pass/fail and never claims a scan ran when it failed.
- [x] ANTI-3 No secrets in the repo (`.env` git-ignored; `.env.example` only).
- [x] ANTI-4 Trust checks and watches stay passive (the same few GETs as a scan), rate-limited, and never scan IP literals or private addresses.
- [x] ANTI-5 No AI in any verdict, diff or alert decision.

## Test Strategy
| ISC | lane | stage | probe |
|---|---|---|---|
| 1-15,17-19 | integrity | 1 | `cd backend && bun test` |
| 16,20 | build | 2 | `bun run backend/scripts/nebius-smoke.ts` (needs key) |
| 21-23 | integrity | 1 | `cd agent && uv run pytest -q` |
| 21-22 | build | 2 | `cd agent && uv run python scripts/chat_probe.py <address>` (agent + backend running) |
| 24 | build | 3 | manual: Agentverse profile URL |
| 25-27 | build | 2 | Interceptor capture at 390/1440 |
| 31 | integrity | 1 | `bun frontend/scripts/contrast.ts` |
| 32 | build | 2 | Interceptor: hero at 390/1440, a mid-transition frame, reduced-motion still |
| 28-29 | integrity | 1 | `test -f README.md && test -f DEMO.md` |
| 30 | build | 3 | manual: live URL |
| 33-36,38-43 | integrity | 1 | `cd backend && bun test` |
| 37,41,44-46 | integrity | 1 | `cd agent && uv run pytest -q` |
| 37,47 | build | 2 | `cd agent && uv run python scripts/trust_probe.py <address>` |
| 42 | build | 2 | manual: /verify page in browser |

## Decisions
- 2026-12-18 Peer feedback (@duc-34, @unisong): testers could not frame the site or scan without owning a site. Added an opt-in framing allowlist (FRAME_ANCESTORS) and one-click demo scans of three fixed public hosts; ownership confirmation stays for every other host.
- 2026-12-16 Direction: trust layer for the agent economy (principal said yes to features 1–5; paid scans held until the deadline is known; MCP/agent-endpoint audits skipped as non-passive).
- 2026-12-16 Trust checks scan as a visitor, not an owner: the same passive GETs a browser makes, so no ownership confirmation is asked. Owner features (watch, rescan) still ask.
- 2026-12-15 discuss skipped: the principal's spec says "make reasonable engineering decisions without repeatedly asking" (proceed override).
- 2026-12-15 Backend in TypeScript/Bun, not Python: LifeOS hook refused new Python ("TypeScript for everything"); the constitution outranks the pasted spec. Fetch.ai's uAgents SDK is Python-only, so F5 is blocked until the principal grants a Python exemption for this project.
- 2026-12-16 Python exemption granted by the principal ("go on the hook change"): the LifeOSHooks no-Python guard now also exempts folders listed in `LIFEOS/USER/CONFIG/python-allowed-paths.txt`; only `ShipSafe/agent/` is listed. Takes effect in the next session (the plugin loads once per session). F5 lives in `agent/` as a thin client of the existing API.
- 2026-12-16 Theme switched from dark violet/cyan to the showcase-motion skill palette at the principal's request ("use this skill … to plan and improve the overall ui").
- 2026-12-16 Dark theme by default (principal: "give it a dark theme by default"), light via a header toggle saved in localStorage; colours are theme variables in globals.css and `bun frontend/scripts/contrast.ts` reads them and checks 34 pairs in both themes.
- 2026-12-15 No shadcn/ui: hand-rolled Tailwind components keep the dependency list short (spec: no unnecessary dependencies).
- 2026-12-15 Deploy and public repo held for the principal's yes (Permission Boundaries P6, P7).

## Status
- 2026-12-16 backend: `bun test` 111/111 pass, `bun check` clean. Live scans: example.com 60/D, github.com 96/A, vercel.com 90/A, expired.badssl.com capped at 40; localhost, 10.0.0.1, 169.254.169.254 refused before any request.
- 2026-12-16 frontend: `bun run build` passes; `bun test tests` 12/12; served landing HTML has every ISC-25 section (curl grep).
- acceptance: not run. Interceptor preflight exit 8 (no pinned test profile on this machine), so ISC-26/27 browser captures are owed.
- 2026-12-16 agent: pytest 30/30; registered as mailbox agent `agent1qt0tze9y0xd7ljt4lezzrvulju44nxt8llw8xlcsukk4wsx4q92rupwclpm`; end-to-end chat through Agentverse returned the real example.com report.
- 2026-12-16 miss: in ASI:One, "@agent1… YES" was re-prompted because the mention travels with the text. Fixed by stripping @-mentions; test `test_asi_one_mention_shape_authorizes` fails on the old code, passes on the fix (32/32). Probe re-run passed.
- 2026-12-16 UI pass with the showcase-motion skill: cream/deep-green/coral/mint/sky theme, Instrument Serif accent, animated real-scan hero, once-only section reveals, real ASI:One transcript. Build passes; acceptance (browser captures) still owed: Interceptor preflight exit 8.
- 2026-12-16 deploy prep: `netlify.toml` (web app, Bun build, security headers), root `Dockerfile` + `deploy/start.sh` (API + agent, exit-on-failure for host restart), DEPLOY.md. Checked: clean frozen Bun install + build with NEXT_PUBLIC_API_URL baked; production backend install starts and answers health; agent `uv sync --frozen --no-dev` ok. Not checked: Docker image build (no Docker here), Netlify build itself.
- 2026-12-16 self-scan of ship-safe.netlify.app scored 75/C (missing CSP, XFO, Referrer, Permissions, COOP, CORP, security.txt; X-Powered-By shown): netlify.toml headers never reached Next-rendered pages. Fix: headers in next.config.ts, nonce CSP in src/proxy.ts (Cache Components off; the Next CSP guide says PPR cannot carry nonces), security.txt. Checked: ShipSafe's own header rules pass 9/9 on the new build's real response. Live rescan owed after deploy.
- 2026-12-17 trust layer built: scripts check (F8), TrustCheck protocol, signed attestations with the agent key, /verify page, badge, rescan+diff, watch alerts, ShopperBot. backend bun test 146/146, agent pytest 50/50, frontend build ok. Found and fixed an existing bug: the agent waited for status "failed" but the API says "error", so failed scans waited 90 s and reported a timeout. Also: every ASI:One user shared one rate limit (all agent calls come from one IP); now a per-boot internal token lets the agent name the user.
- 2026-12-17 landing page reworked around the agent story (hero: real ShopperBot verdicts; sections: ask/verdict/verify, for agents with the protocol, for site owners with scan form, rescan, watch, badge). Build passes; contrast 70/70 with the new verified-on-page pair; served HTML has every section. Not seen in a browser.
- 2026-12-17 ISC-37 closed live: Railway agent (AGENT_SEED_PHRASE applied; log shows "Manifest published successfully: ShipSafeTrustCheck") answered ShopperBot --mailbox over Agentverse: example.com=stop 60/D, github.com=go 95/A, expired.badssl.com=stop Incomplete; all 3 signatures verified by ShopperBot (Identity.verify_digest) and by the hosted API (/attestation valid, signerIsShipSafe, digestMatchesReport); badge for github.com shows signed A 95. Earlier no-answer cause was the seed not reaching the container. ShopperBot now exits after its mailbox delete and ignores replies it did not ask for (a stale redelivered reply was seen and ignored on rerun).
- Blocked: ISC-20 (Nebius billing does not accept Nigeria; principal asking organizers), ISC-24 ASI:One discovery check, ISC-30 (principal deploys).
