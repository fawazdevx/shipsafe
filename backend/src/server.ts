// ShipSafe HTTP API (Bun.serve). Versioned under /api/v1.

import { analyze, ask, nebiusConfigured, type ChatFn, type ChatMessage } from "./analyst/analyst";
import { STACKS, type Stack } from "./analyst/snippets";
import { SCANNER_VERSION } from "./scanner/orchestrator";
import { CATEGORY_WEIGHTS, SEVERITY_POINTS, CRITICAL_CAP, MIN_COVERAGE } from "./scanner/scoring";
import { ScanService, ServiceError, type ServiceOptions } from "./service";

export interface AppOptions extends ServiceOptions {
  chat?: ChatFn;
  corsOrigin?: string;
  trustProxy?: boolean;
}

const MAX_BODY = 16 * 1024;

/** An origin as browsers send it: scheme://host[:port], no path or trailing slash. A bare host gets https://. */
export function normalizeOrigin(raw: string | undefined): string {
  const v = (raw ?? "").trim().replace(/\/+$/, "");
  if (!v || v === "*") return "*";
  const withScheme = /^https?:\/\//i.test(v) ? v : `https://${v}`;
  try {
    return new URL(withScheme).origin;
  } catch {
    return withScheme;
  }
}

export function createApp(opts: AppOptions = {}) {
  const service = new ScanService(opts);
  const cors = {
    "Access-Control-Allow-Origin": normalizeOrigin(opts.corsOrigin ?? process.env.CORS_ORIGIN),
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
  };
  const security = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
  };
  const json = (data: unknown, status = 200) =>
    new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json", ...cors, ...security } });
  const fail = (status: number, code: string, message: string) => json({ error: { code, message } }, status);

  async function body(req: Request): Promise<any> {
    const len = Number(req.headers.get("content-length") ?? 0);
    if (len > MAX_BODY) throw new ServiceError(413, "too_large", "Request body too large.");
    const text = await req.text();
    if (text.length > MAX_BODY) throw new ServiceError(413, "too_large", "Request body too large.");
    try {
      return text ? JSON.parse(text) : {};
    } catch {
      throw new ServiceError(400, "bad_json", "Request body must be JSON.");
    }
  }

  const clientOf = (req: Request, server: { requestIP(r: Request): { address: string } | null }) => {
    if (opts.trustProxy ?? process.env.TRUST_PROXY === "1") {
      const xf = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
      if (xf) return xf;
    }
    return server.requestIP(req)?.address ?? "unknown";
  };

  const parseStack = (v: unknown): Stack | undefined => (typeof v === "string" && (STACKS as readonly string[]).includes(v) ? (v as Stack) : undefined);

  async function handle(req: Request, server: any): Promise<Response> {
    const url = new URL(req.url);
    const p = url.pathname.replace(/\/+$/, "");
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });

    if (p === "/api/v1/health" && req.method === "GET") {
      return json({
        ok: true,
        scannerVersion: SCANNER_VERSION,
        nebius: { configured: nebiusConfigured(), model: process.env.NEBIUS_MODEL ?? (nebiusConfigured() ? "auto" : null) },
        ...service.stats(),
      });
    }

    if (p === "/api/v1/scoring" && req.method === "GET") {
      return json({ categoryWeights: CATEGORY_WEIGHTS, severityPoints: SEVERITY_POINTS, criticalCap: CRITICAL_CAP, minCoverageForGrade: MIN_COVERAGE });
    }

    if (p === "/api/v1/scan" && req.method === "POST") {
      const b = await body(req);
      if (typeof b.url !== "string") return fail(400, "invalid_url", "Provide `url` as a string.");
      const { job, deduped } = service.start(b.url, b.authorized === true, clientOf(req, server));
      return json({ scanId: job.id, status: job.status, target: job.target, deduped }, 202);
    }

    let m = p.match(/^\/api\/v1\/scan\/([0-9a-f-]{36})$/);
    if (m && req.method === "GET") {
      const job = service.job(m[1]!);
      if (!job) {
        // Jobs live in memory; a finished report survives restarts.
        if (service.report(m[1]!)) return json({ scanId: m[1], status: "done", reportId: m[1] });
        return fail(404, "not_found", "Unknown scan id.");
      }
      return json({
        scanId: job.id,
        status: job.status,
        target: job.target,
        reportId: job.status === "done" ? job.id : undefined,
        error: job.error ? { code: job.errorCode, message: job.error } : undefined,
      });
    }

    m = p.match(/^\/api\/v1\/report\/([0-9a-f-]{36})(\/analyze|\/ask)?$/);
    if (m) {
      const report = service.report(m[1]!);
      if (!report) return fail(404, "not_found", "Report not found.");
      if (!m[2] && req.method === "GET") return json(report);

      if (m[2] === "/analyze" && req.method === "POST") {
        const b = await body(req);
        const stack = parseStack(b.stack);
        const cacheKey = stack ?? "generic";
        const cached = service.cachedAnalysis(report.id, cacheKey);
        if (cached) return json(cached);
        service.rateLimit(clientOf(req, server), "ai", 10, 100);
        const a = await analyze(report, { stack, chat: opts.chat });
        service.saveAnalysis(report.id, cacheKey, a);
        return json(a);
      }

      if (m[2] === "/ask" && req.method === "POST") {
        const b = await body(req);
        if (typeof b.question !== "string" || !b.question.trim()) return fail(400, "bad_question", "Provide `question`.");
        service.rateLimit(clientOf(req, server), "ai", 10, 100);
        const history: ChatMessage[] = Array.isArray(b.history)
          ? b.history.filter((h: any) => h && typeof h.content === "string" && (h.role === "user" || h.role === "assistant"))
          : [];
        return json(await ask(report, b.question, { chat: opts.chat, history }));
      }
    }

    return fail(404, "not_found", "No such endpoint.");
  }

  return {
    service,
    async fetch(req: Request, server: any): Promise<Response> {
      try {
        return await handle(req, server);
      } catch (e) {
        if (e instanceof ServiceError) return fail(e.status, e.code, e.message);
        console.error("[shipsafe] unhandled error:", e);
        return fail(500, "internal", "Something went wrong on our side.");
      }
    },
  };
}

if (import.meta.main) {
  const app = createApp({ dbPath: process.env.SHIPSAFE_DB ?? "shipsafe.db" });
  // Listen on every interface: a container host routes public traffic in from outside the container.
  const server = Bun.serve({ hostname: process.env.HOST ?? "0.0.0.0", port: Number(process.env.PORT ?? 8787), fetch: app.fetch });
  console.log(`ShipSafe API on http://localhost:${server.port} (Nebius ${nebiusConfigured() ? "configured" : "NOT configured: AI uses the built-in fallback"})`);
}
