# Deploying ShipSafe

ShipSafe has three parts. They deploy to two places:

| Part | Where | Why |
|---|---|---|
| Web app (`frontend/`, Next.js 16) | **Netlify** | `netlify.toml` is ready |
| API (`backend/`, Bun + SQLite) | an always-on container host | it is a long-running Bun server; Netlify Functions run Node and cannot host it |
| Agent (`agent/`, Python uAgents) | the same container | it must stay connected to its Agentverse mailbox; Netlify cannot run it |

The root `Dockerfile` runs the API and the agent together. If either process stops, the container exits so the host restarts it.

Deploy the container first: the web app needs its URL at build time.

## 1. API + agent container

Use any host that runs a Dockerfile **without sleeping** (a host that spins down idle services leaves the agent offline in ASI:One). Render (paid instance), Railway, Fly.io or a small VPS all work.

Point the host at this repo, root directory, `Dockerfile`. Expose port `8787` (or let the host set `PORT`; the start script follows it).

Environment variables:

| Variable | Value |
|---|---|
| `AGENT_SEED_PHRASE` | **the same seed as your local `agent/.env`**, so the deployed agent keeps the registered address `agent1qt0tze9…` |
| `CORS_ORIGIN` | your Netlify URL, e.g. `https://shipsafe.netlify.app` (fill in after step 2, then restart) |
| `SHIPSAFE_WEB_URL` | the same Netlify URL; the agent puts report links in its replies |
| `NEBIUS_API_KEY` | optional; leave unset if you have no key (the report still works, labelled) |
| `NEBIUS_MODEL` | optional |

`AGENTVERSE_API_KEY` is not needed at runtime: the mailbox is already registered to the agent's address.

Persistent disk (optional): mount a volume at `/data` to keep reports across restarts. Without one, reports reset on each deploy.

Check: `https://<your-api-host>/api/v1/health` returns `{"ok":true,...}`, and the host's logs show `Successfully registered as mailbox agent` or the agent address with no `mailbox not found` warning.

**Then stop the agent on your own machine.** Two copies with the same seed poll the same mailbox and would split the conversations between them.

## 2. Web app on Netlify

1. Netlify → Add new site → Import from Git → pick this repo. `netlify.toml` sets base `frontend`, the build command (`bun install --frozen-lockfile && bun run build`) and the publish directory.
2. Site configuration → Environment variables → add `NEXT_PUBLIC_API_URL` = `https://<your-api-host>` (no trailing slash).
3. Deploy. `NEXT_PUBLIC_API_URL` is baked into the build, so redeploy whenever it changes.
4. Optional: `FRAME_ANCESTORS` = the https origins allowed to embed the site in an iframe (space-separated, e.g. a hackathon tester). Empty keeps `frame-ancestors 'none'` and `X-Frame-Options: DENY`. Wildcards like `*` or `https:` are dropped, so the clickjacking check keeps passing. Redeploy after changing it.

Netlify builds with Bun because `frontend/bun.lock` is the only lockfile and `frontend/package.json` has no `packageManager` field. Keep it that way: adding a `package-lock.json` switches Netlify back to npm.

## 3. Connect them

Set `CORS_ORIGIN` and `SHIPSAFE_WEB_URL` on the container to the Netlify URL, then restart it.

## 4. Verify

- Open the Netlify site, scan a domain you own, and confirm the report loads.
- Scan the Netlify site itself with ShipSafe. The app sends HSTS, a nonce-based CSP (no `'unsafe-inline'` scripts), X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP, CORP and `/.well-known/security.txt`, and hides `X-Powered-By`.
- In ASI:One, send `@agent1qt0tze9y0xd7ljt4lezzrvulju44nxt8llw8xlcsukk4wsx4q92rupwclpm check example.com`, then the same mention with `YES`. The report link in the reply should point to the Netlify site.
