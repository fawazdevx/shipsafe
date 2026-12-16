# ShipSafe API (Bun) + ShipSafe Security Agent (Python uAgents) in one always-on container.
# Netlify hosts the web app; this image runs on any container host (Render, Railway, Fly.io, a VPS). See DEPLOY.md.
FROM oven/bun:1 AS bun

FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim
COPY --from=bun /usr/local/bin/bun /usr/local/bin/bun
WORKDIR /app

# Backend: no runtime npm dependencies; only Bun.
COPY backend/package.json backend/bun.lock backend/
RUN cd backend && bun install --frozen-lockfile --production
COPY backend/src backend/src

# Agent
COPY agent/pyproject.toml agent/uv.lock agent/
RUN cd agent && uv sync --frozen --no-dev
COPY agent/shipsafe_agent agent/shipsafe_agent
COPY agent/AGENT_README.md agent/

COPY deploy/start.sh /app/start.sh
RUN mkdir -p /data && useradd --create-home --uid 10001 shipsafe && chown -R shipsafe /app /data
USER shipsafe

ENV PORT=8787 \
    SHIPSAFE_DB=/data/shipsafe.db \
    TRUST_PROXY=1 \
    PYTHONUNBUFFERED=1
EXPOSE 8787
# The uv base image may set its own entrypoint; clear it so the start script is what runs.
ENTRYPOINT []
CMD ["sh", "/app/start.sh"]
