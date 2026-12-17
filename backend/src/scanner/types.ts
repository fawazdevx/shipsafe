// Structured result types shared by every scanner check.
// The scanner is the source of truth: these objects come only from deterministic
// checks and are never written or altered by the AI analyst.

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Status = "pass" | "fail" | "warning" | "not_assessed" | "not_applicable";
export type Category =
  | "https"
  | "tls"
  | "headers"
  | "cookies"
  | "disclosure"
  | "policies"
  | "redirects"
  | "scripts";
export type Confidence = "high" | "medium" | "low";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export interface Finding {
  id: string;
  category: Category;
  title: string;
  /** Impact if this check fails. */
  severity: Severity;
  status: Status;
  description: string;
  /** What the scanner actually observed. Never contains cookie values. */
  evidence: string;
  impact: string;
  recommendation: string;
  remediation: string;
  confidence: Confidence;
}

export interface RedirectHop {
  url: string;
  status?: number;
  location?: string;
  ip?: string;
  error?: string;
}

export interface CategoryScore {
  category: Category;
  weight: number;
  /** Points earned within the category, 0..weight. */
  earned: number;
  scoredChecks: number;
  assessed: boolean;
  /** False when every check in the category was not applicable (e.g. no cookies set). */
  applicable: boolean;
  /** 0-100 within the category; null when nothing in it was assessed. */
  score: number | null;
}

export interface Report {
  id: string;
  target: string;
  hostname: string;
  startedAt: string;
  finishedAt: string;
  score: number | null;
  grade: string;
  /** Percent of the total category weight that was assessed. */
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

export class TargetError extends Error {
  constructor(
    public code: "invalid_url" | "blocked_address" | "dns_failure" | "blocked_port",
    message: string,
  ) {
    super(message);
    this.name = "TargetError";
  }
}

export function finding(f: Omit<Finding, "impact" | "recommendation" | "remediation" | "confidence"> & Partial<Finding>): Finding {
  return {
    impact: "",
    recommendation: "",
    remediation: "",
    confidence: "high",
    ...f,
  };
}

/** Truncate untrusted text from a website before it goes into evidence. */
export function clip(value: string, max = 300): string {
  const clean = value.replace(/[\u0000-\u001f\u007f]/g, " ");
  return clean.length > max ? `${clean.slice(0, max)}… (${clean.length} chars)` : clean;
}
