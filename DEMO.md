# ShipSafe demo script (about 4 minutes)

The point to land: the agent really connects to a real site, the findings come with the evidence it saw, and the open model on Nebius turns them into fixes for the developer's stack.

## Before recording

- API running with `NEBIUS_API_KEY` set; `bun run nebius:smoke` exits 0.
- Agent running and connected to Agentverse; ShipSafe Security Agent shows in ASI:One search.
- Pick a demo domain you own, with known gaps (a fresh Vercel or Nginx deploy with no custom headers works well). Scan it once beforehand so you know what it will show; don't rely on the 60 s dedup cache during the take.

## 0:00 – 0:30 · The problem

"AI tools let us ship in an afternoon. Security config is what gets skipped: missing HSTS, cookies without Secure, sites that never redirect to HTTPS. ShipSafe is an agent you can hire to check that before launch."

## 0:30 – 1:00 · Discover and hire (ASI:One)

1. In ASI:One: *"Find an agent that can check whether my website is secure."*
2. ASI:One surfaces **ShipSafe Security Agent**. Open it.
3. Agent: "Which domain would you like me to assess?"

## 1:00 – 2:00 · Request, authorize, execute

1. *"Please check mydemo.com. I own this domain."*
2. Agent asks for explicit authorization. Say why: ShipSafe never scans without it.
3. Reply **YES**. The agent says the assessment started.
4. While it runs (a few seconds), show the API log or `GET /api/v1/scan/{id}` going `running` → `done`. This is the real tool execution.

## 2:00 – 3:00 · Results in the chat

Walk through the reply:
- Score, grade and **coverage** (explain: unassessed never counts as a pass).
- Top findings with **evidence**, e.g. `Header Strict-Transport-Security is not present` or `http://mydemo.com/ → 200`.
- Prioritized fixes written by the open model on Nebius (name the model shown).
- Ask a follow-up: *"How do I fix this in Next.js?"* and show the config snippet.

## 3:00 – 3:40 · Proof it's not made up

1. Open the report link in the web app. Same report id, same findings.
2. Expand a finding: the evidence block is what the server returned.
3. Run `curl -sI https://mydemo.com` in a terminal and show the same missing header.
4. Try `http://169.254.169.254` in the web form: refused before any request (SSRF protection).

## 3:40 – 4:00 · Close

"Deterministic scanner as the source of truth, an open model on Nebius for the reasoning, and a Fetch.ai agent you can hire from ASI:One. Don't just ship fast. Ship securely."
