// Deterministic, documented scoring. Same findings in -> same score out.
//
// 1. Each check is worth points by the severity of failing it:
//    critical 10, high 6, medium 3, low 1, info 0 (info never moves the score).
// 2. Within a category: pass earns full points, warning half, fail zero.
//    not_assessed and not_applicable earn nothing and are left out of the category's
//    denominator, but not_assessed lowers coverage (it is never treated as a pass).
// 3. Category score = earned / possible. Overall = weighted mean of assessed
//    categories using CATEGORY_WEIGHTS (normalised over the categories assessed).
// 4. Coverage = share of category weight (excluding not-applicable categories)
//    that was actually assessed, scaled by the share of check points assessed.
// 5. Any FAILED critical check caps the overall score at 40.
// 6. Grade: A >= 90, B >= 80, C >= 70, D >= 60, else F; coverage < 60% -> "Incomplete".

import type { Category, CategoryScore, Finding, Severity } from "./types";

export const CATEGORY_WEIGHTS: Record<Category, number> = {
  https: 15,
  tls: 20,
  headers: 25,
  cookies: 15,
  disclosure: 10,
  policies: 10,
  redirects: 5,
  // Added 2026-12-16. Weights are normalised over assessed categories, so a site with no third-party
  // scripts (not applicable) scores exactly as before.
  scripts: 10,
};

export const SEVERITY_POINTS: Record<Severity, number> = {
  critical: 10,
  high: 6,
  medium: 3,
  low: 1,
  info: 0,
};

export const CRITICAL_CAP = 40;
export const MIN_COVERAGE = 60;

export interface ScoreResult {
  score: number | null;
  grade: string;
  coverage: number;
  cappedByCritical: boolean;
  categories: CategoryScore[];
}

export function score(findings: Finding[]): ScoreResult {
  const categories: CategoryScore[] = [];
  let weightedSum = 0;
  let assessedWeight = 0;
  let coverageNum = 0;
  let coverageDen = 0;

  for (const [cat, weight] of Object.entries(CATEGORY_WEIGHTS) as [Category, number][]) {
    const fs = findings.filter((f) => f.category === cat);
    let possible = 0;
    let earned = 0;
    let missing = 0;
    let scored = 0;
    for (const f of fs) {
      const pts = SEVERITY_POINTS[f.severity];
      if (f.status === "not_assessed") missing += pts || 1;
      if (pts === 0) continue;
      if (f.status === "pass") (possible += pts), (earned += pts), scored++;
      else if (f.status === "warning") (possible += pts), (earned += pts / 2), scored++;
      else if (f.status === "fail") (possible += pts), scored++;
    }
    const applicable = fs.some((f) => f.status !== "not_applicable");
    const assessed = possible > 0;
    const catScore = assessed ? (earned / possible) * 100 : null;
    if (applicable) {
      coverageDen += weight;
      if (assessed) coverageNum += weight * (possible / (possible + missing));
    }
    if (assessed) {
      weightedSum += weight * (catScore as number);
      assessedWeight += weight;
    }
    categories.push({
      category: cat,
      weight,
      earned: assessed ? Math.round((weight * (catScore as number)) / 10) / 10 : 0,
      scoredChecks: scored,
      assessed,
      applicable,
      score: catScore === null ? null : Math.round(catScore),
    });
  }

  const coverage = coverageDen ? Math.round((coverageNum / coverageDen) * 100) : 0;
  let overall = assessedWeight ? Math.round(weightedSum / assessedWeight) : null;
  const criticalFail = findings.some((f) => f.severity === "critical" && f.status === "fail");
  let capped = false;
  if (overall !== null && criticalFail && overall > CRITICAL_CAP) {
    overall = CRITICAL_CAP;
    capped = true;
  }
  return { score: overall, grade: grade(overall, coverage), coverage, cappedByCritical: capped, categories };
}

export function grade(s: number | null, coverage: number): string {
  if (s === null || coverage < MIN_COVERAGE) return "Incomplete";
  if (s >= 90) return "A";
  if (s >= 80) return "B";
  if (s >= 70) return "C";
  if (s >= 60) return "D";
  return "F";
}
