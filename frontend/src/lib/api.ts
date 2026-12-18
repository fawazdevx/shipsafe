// Client for the ShipSafe API. Types mirror backend/src/scanner/types.ts.

/**
 * The API origin. A value without a scheme ("api.example.com") would be fetched as a path on this site,
 * so it gets https:// added; localhost gets http://. An empty value falls back to the local API.
 */
export function apiBase(raw: string | undefined): string {
  const v = (raw ?? "").trim().replace(/\/+$/, "");
  if (!v) return "http://localhost:8787";
  if (/^https?:\/\//i.test(v)) return v;
  return /^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(v) ? `http://${v}` : `https://${v}`;
}

export const API_BASE = apiBase(process.env.NEXT_PUBLIC_API_URL);

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Status = "pass" | "fail" | "warning" | "not_assessed" | "not_applicable";
export type Category = "https" | "tls" | "headers" | "cookies" | "disclosure" | "policies" | "redirects" | "scripts";

export interface Finding {
  id: string;
  category: Category;
  title: string;
  severity: Severity;
  status: Status;
  description: string;
  evidence: string;
  impact: string;
  recommendation: string;
  remediation: string;
  confidence: "high" | "medium" | "low";
}

export interface CategoryScore {
  category: Category;
  weight: number;
  earned: number;
  scoredChecks: number;
  assessed: boolean;
  applicable: boolean;
  score: number | null;
}

export interface RedirectHop {
  url: string;
  status?: number;
  location?: string;
  error?: string;
}

export interface Report {
  id: string;
  target: string;
  hostname: string;
  startedAt: string;
  finishedAt: string;
  score: number | null;
  grade: string;
  coverage: number;
  cappedByCritical: boolean;
  categories: CategoryScore[];
  counts: Record<Severity, number>;
  findings: Finding[];
  httpsChain: RedirectHop[];
  httpChain: RedirectHop[];
  limitations: string[];
  scannerVersion: string;
}

export interface Remediation {
  findingId: string;
  problem: string;
  whyItMatters: string;
  solution: string;
  configuration: string;
  example: string;
  verification: string;
}

export interface Analysis {
  source: "nebius" | "fallback";
  model?: string;
  stack?: string;
  summary: string;
  priorities: { findingId: string; rank: number; reason: string }[];
  remediations: Remediation[];
  stackSnippet?: string;
  notice?: string;
}

export interface ScanStatus {
  scanId: string;
  status: "queued" | "running" | "done" | "error";
  target?: string;
  reportId?: string;
  error?: { code: string; message: string };
}

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      ...init,
      headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "network", "Can't reach the ShipSafe API. Check your connection and try again.");
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const e = (body as { error?: { code: string; message: string } }).error;
    throw new ApiError(res.status, e?.code ?? "error", e?.message ?? `Request failed (${res.status}).`);
  }
  return body as T;
}

export interface Attestation {
  reportId: string;
  digest: string;
  signer: string;
  signature: string;
  signedAt: string;
  expectedSigner: string;
  digestMatchesReport: boolean;
  signatureValid: boolean;
  signerIsShipSafe: boolean;
  valid: boolean;
}

export interface TrustResult {
  verdict: "go" | "caution" | "stop" | "unknown";
  reasons: string[];
  target: string;
  hostname: string;
  reportId: string;
  score: number | null;
  grade: string;
  coverage: number;
  scannedAt: string;
  digest: string;
}

export const api = {
  attestation: (id: string) => call<Attestation>(`/api/v1/report/${id}/attestation`),
  trust: (id: string) => call<TrustResult>(`/api/v1/report/${id}/trust`),
  digest: (id: string) => call<{ reportId: string; digest: string; canonical: string }>(`/api/v1/report/${id}/digest`),
  badgeUrl: (host: string) => `${API_BASE}/api/v1/badge/${host}.svg`,
  startScan: (url: string, authorized: boolean, demo = false) =>
    call<ScanStatus & { deduped: boolean }>("/api/v1/scan", { method: "POST", body: JSON.stringify({ url, authorized, demo }) }),
  scan: (id: string) => call<ScanStatus>(`/api/v1/scan/${id}`),
  report: (id: string) => call<Report>(`/api/v1/report/${id}`),
  analyze: (id: string, stack?: string) =>
    call<Analysis>(`/api/v1/report/${id}/analyze`, { method: "POST", body: JSON.stringify({ stack }) }),
  ask: (id: string, question: string, history: { role: "user" | "assistant"; content: string }[]) =>
    call<{ source: "nebius" | "fallback"; model?: string; answer: string }>(`/api/v1/report/${id}/ask`, {
      method: "POST",
      body: JSON.stringify({ question, history }),
    }),
};

/** Client-side pre-check; the API repeats every check authoritatively. */
export function checkUrl(raw: string): string | null {
  const v = raw.trim();
  if (!v) return "Enter your website address.";
  let u: URL;
  try {
    u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(v) ? v : `https://${v}`);
  } catch {
    return "That doesn't look like a website address.";
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return "Only http and https addresses can be assessed.";
  if (u.port && u.port !== "80" && u.port !== "443") return "Only standard ports (80 and 443) are assessed.";
  const h = u.hostname;
  if (!h.includes(".") || h === "localhost" || /^\d+\.\d+\.\d+\.\d+$/.test(h) || h.startsWith("[")) {
    return "Enter a public domain name, like example.com.";
  }
  return null;
}

export const STACKS: { id: string; label: string }[] = [
  { id: "nextjs", label: "Next.js" },
  { id: "react", label: "React" },
  { id: "node", label: "Node.js" },
  { id: "express", label: "Express.js" },
  { id: "nestjs", label: "NestJS" },
  { id: "fastapi", label: "FastAPI" },
  { id: "nginx", label: "Nginx" },
  { id: "vercel", label: "Vercel" },
];

export const CATEGORY_LABELS: Record<Category, string> = {
  https: "HTTPS",
  tls: "TLS & certificate",
  headers: "Security headers",
  cookies: "Cookies",
  disclosure: "Information disclosure",
  policies: "Security policies",
  redirects: "Redirects",
  scripts: "Third-party scripts",
};
