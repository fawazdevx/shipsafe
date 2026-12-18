// ShipSafe HTTP API (Bun.serve). Versioned under /api/v1.

import { analyze, ask, nebiusConfigured, type ChatFn, type ChatMessage } from "./analyst/analyst";
import { STACKS, type Stack } from "./analyst/snippets";
import { SCANNER_VERSION } from "./scanner/orchestrator";
import { CATEGORY_WEIGHTS, SEVERITY_POINTS, CRITICAL_CAP, MIN_COVERAGE } from "./scanner/scoring";
import { parseTarget } from "./scanner/target";
import { TargetError, type Report } from "./scanner/types";
import { ScanService, ServiceError, type ServiceOptions } from "./service";
import { badgeSvg } from "./badge";
import { canonical, diffReports, digestHex, isRegression, verdictOf, verifyAgentSignature } from "./trust";

/** The ShipSafe agent on Agentverse. Only its signatures are stored as attestations. */
export const DEFAULT_AGENT_ADDRESS = "agent1qt0tze9y0xd7ljt4lezzrvulju44nxt8llw8xlcsukk4wsx4q92rupwclpm";
const TRUST_MAX_AGE_MS = 60 * 60 * 1000;
/** Public sites anyone may run a one-click demo scan against, no ownership confirmation (a reserved documentation domain, a large public site, a public TLS test site). */
export const DEMO_HOSTS = new Set(["example.com", "github.com", "expired.badssl.com"]);

export interface AppOptions extends ServiceOptions {
  chat?: ChatFn;
  agentAddress?: string;
  /** Shared secret the co-located agent sends so the API can rate-limit per chat user, not per agent. */
  internalToken?: string;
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

  const internalToken = opts.internalToken ?? process.env.SHIPSAFE_INTERNAL_TOKEN ?? "";
  const clientOf = (req: Request, server: { requestIP(r: Request): { address: string } | null }) => {
    // The agent relays many users from one address. With the container's internal token it names the user instead.
    const forClient = req.headers.get("x-shipsafe-client");
    if (internalToken.length >= 24 && forClient && req.headers.get("authorization") === `Bearer ${internalToken}`) {
      return `agent-user:${forClient.slice(0, 120)}`;
    }
    if (opts.trustProxy ?? process.env.TRUST_PROXY === "1") {
      const xf = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
      if (xf) return xf;
    }
    return server.requestIP(req)?.address ?? "unknown";
  };

  const agentAddress = opts.agentAddress ?? process.env.SHIPSAFE_AGENT_ADDRESS ?? DEFAULT_AGENT_ADDRESS;

  const trustPayload = (r: Report, cached: boolean) => ({
    ...verdictOf(r),
    target: r.target,
    hostname: r.hostname,
    reportId: r.id,
    score: r.score,
    grade: r.grade,
    coverage: r.coverage,
    scannedAt: r.finishedAt,
    cached,
    digest: digestHex(r),
    attestation: service.attestation(r.id) ?? null,
  });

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
      // A demo scan skips the ownership confirmation only for the fixed public demo hosts, and runs as a
      // visitor scan (the same passive GETs and rate limit as a trust check).
      const demo = b.demo === true && b.authorized !== true;
      if (demo) {
        let host = "";
        try {
          host = parseTarget(b.url).hostname;
        } catch (e) {
          if (e instanceof TargetError) return fail(400, e.code, e.message);
          throw e;
        }
        if (!DEMO_HOSTS.has(host)) return fail(400, "not_a_demo_target", `Demo scans are limited to ${[...DEMO_HOSTS].join(", ")}. For any other site, confirm you own it or are authorized to assess it.`);
      }
      const { job, deduped } = service.start(b.url, b.authorized === true, clientOf(req, server), { fresh: b.fresh === true, visitor: demo });
      return json({ scanId: job.id, status: job.status, target: job.target, deduped }, 202);
    }

    if (p === "/api/v1/trust" && req.method === "POST") {
      const b = await body(req);
      if (typeof b.url !== "string") return fail(400, "invalid_url", "Provide `url` as a string.");
      let target: string;
      try {
        target = parseTarget(b.url).href;
      } catch (e) {
        if (e instanceof TargetError) return fail(400, e.code, e.message);
        throw e;
      }
      const hit = service.latestFor(target, TRUST_MAX_AGE_MS);
      if (hit) return json(trustPayload(hit, true));
      const { job } = service.start(target, false, clientOf(req, server), { visitor: true });
      let done;
      try {
        done = await service.wait(job.id, 75_000);
      } catch (e) {
        if (e instanceof ServiceError && e.code === "timeout") return json({ verdict: "unknown", reasons: ["the assessment did not finish in time"], target, scanId: job.id });
        throw e;
      }
      const r = done.status === "done" ? service.report(done.id) : undefined;
      if (!r) return json({ verdict: "unknown", reasons: [done.error ?? "the assessment failed"], target, errorCode: done.errorCode ?? "scan_failed" });
      return json(trustPayload(r, false));
    }

    if (p === "/api/v1/diff" && req.method === "GET") {
      const a = service.report(url.searchParams.get("from") ?? "");
      const c = service.report(url.searchParams.get("to") ?? "");
      if (!a || !c) return fail(404, "not_found", "Report not found.");
      if (a.hostname !== c.hostname) return fail(400, "different_sites", "Both reports must be for the same site.");
      const d = diffReports(a, c);
      return json({ ...d, regression: isRegression(d) });
    }

    let m = p.match(/^\/api\/v1\/badge\/([a-z0-9.-]{1,253})\.svg$/i);
    if (m && req.method === "GET") {
      const hit = service.latestAttested(m[1]!);
      const valid = hit ? hit.attestation.signer === agentAddress && hit.attestation.digest === digestHex(hit.report) && verifyAgentSignature(hit.attestation.signer, hit.attestation.digest, hit.attestation.signature) : false;
      return new Response(badgeSvg(m[1]!.toLowerCase(), valid && hit ? hit.report.grade : null, valid && hit ? hit.report.score : null), {
        headers: { "Content-Type": "image/svg+xml; charset=utf-8", "Cache-Control": "max-age=300", "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'", ...cors },
      });
    }

    m = p.match(/^\/api\/v1\/scan\/([0-9a-f-]{36})$/);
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

    m = p.match(/^\/api\/v1\/report\/([0-9a-f-]{36})(\/analyze|\/ask|\/digest|\/attestation|\/trust)?$/);
    if (m) {
      const report = service.report(m[1]!);
      if (!report) return fail(404, "not_found", "Report not found.");
      if (!m[2] && req.method === "GET") return json(report);

      if (m[2] === "/digest" && req.method === "GET") return json({ reportId: report.id, digest: digestHex(report), canonical: canonical(report) });

      if (m[2] === "/trust" && req.method === "GET") return json(trustPayload(report, true));

      if (m[2] === "/attestation" && req.method === "GET") {
        const a = service.attestation(report.id);
        if (!a) return fail(404, "not_found", "This report has not been signed.");
        const digest = digestHex(report);
        return json({
          reportId: report.id,
          ...a,
          expectedSigner: agentAddress,
          digestMatchesReport: a.digest === digest,
          signatureValid: verifyAgentSignature(a.signer, a.digest, a.signature),
          signerIsShipSafe: a.signer === agentAddress,
          valid: a.digest === digest && a.signer === agentAddress && verifyAgentSignature(a.signer, a.digest, a.signature),
        });
      }

      if (m[2] === "/attestation" && req.method === "POST") {
        const b = await body(req);
        if (typeof b.signer !== "string" || typeof b.signature !== "string") return fail(400, "bad_attestation", "Provide `signer` and `signature`.");
        if (b.signer !== agentAddress) return fail(403, "unknown_signer", "Only the ShipSafe agent can sign reports.");
        const digest = digestHex(report);
        if (!verifyAgentSignature(b.signer, digest, b.signature)) return fail(400, "bad_signature", "The signature does not match this report.");
        service.saveAttestation(report.id, { digest, signer: b.signer, signature: b.signature });
        return json({ reportId: report.id, digest, signer: b.signer, stored: true }, 201);
      }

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
