# ShipSafe demo script (about 4 minutes)

The point to land: agents are starting to buy, sign up and send data on people's behalf, and nothing tells them whether a website is safe to trust. ShipSafe is the agent they ask, and its answer is evidence-backed and signed, so nobody has to take it on faith.

## Before recording

- The hosted API and agent are up: `https://<api>/api/v1/health` is ok, and the Railway log shows the agent address with no mailbox warning.
- Run `uv run python scripts/shopper_bot.py --mailbox <shipsafe address> example.com github.com` once beforehand so you know the verdicts (results are cached for an hour, which keeps the take fast).
- A demo site you own with a known gap (a fresh deploy with no security headers works well).
- Browser tabs: ship-safe.netlify.app, ASI:One, one `/verify/<id>` page from the dry run.

## 0:00 – 0:30 · The problem

"AI agents now shop, book and sign up for us. Before one types a card number into a checkout, who tells it whether that site is safe? Today, nobody. A human glances at the padlock; an agent doesn't even do that."

## 0:30 – 1:30 · An agent asks ShipSafe first

Terminal, ShopperBot:

```
uv run python scripts/shopper_bot.py --mailbox agent1qt0tze9y0xd7ljt4lezzrvulju44nxt8llw8xlcsukk4wsx4q92rupwclpm example.com github.com
```

- ShopperBot sends `TrustCheckRequest` over the Fetch.ai network.
- example.com comes back **stop**: "HTTP does not redirect to HTTPS". ShopperBot refuses to pay.
- github.com comes back **go** (95, A). ShopperBot proceeds.
- Point at "Signature: valid": ShopperBot checked ShipSafe's signature itself with the uagents SDK.

"The verdict is fixed rules over a real passive scan. No model decides it."

## 1:30 – 2:15 · Don't trust us, verify

Open the `verify_url` ShopperBot printed:

- The three checks: digest matches the report, signature valid, signer is ShipSafe.
- The Python snippet anyone can run with `uagents` to check it independently.
- The badge a site owner can embed; it only ever shows a signed grade.

## 2:15 – 3:30 · The owner's side, in ASI:One

- `@agent1qt0… check <your site>` → authorization prompt → `@agent1qt0… YES`.
- The report: score, top issues with the evidence the scanner saw, fixes for the stack you named, and "Signed with ShipSafe's Fetch.ai agent key".
- Apply one fix live (add a header), redeploy, then `@agent1qt0… I fixed it`: the rescan shows **Fixed (1)** and the score going up.
- `@agent1qt0… watch it`: "I'll message you only if it gets worse."

## 3:30 – 4:00 · Close

"ShipSafe is the security trust layer for the agent economy: other agents ask it before they act, every answer is signed, and owners get a loop to fix and prove it. Passive only, never an exploit, never a guessed verdict."

## Honest notes for Q&A

- Passive configuration checks only: not a penetration test.
- Trust checks scan as a visitor (the same GETs a browser makes), so they need no owner confirmation; owner features do.
- The AI analyst runs on Nebius when a key is configured; without one, fixes come from the scanner's built-in remediation, and the reply says so.
