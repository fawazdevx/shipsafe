// Usage: bun scripts/scan.ts example.com [--json]
import { runAssessment, issues } from "../src/scanner/orchestrator";

const target = process.argv[2];
if (!target) {
  console.error("usage: bun scripts/scan.ts <domain-or-url> [--json]");
  process.exit(2);
}
try {
  const r = await runAssessment(target);
  if (process.argv.includes("--json")) {
    console.log(JSON.stringify(r, null, 2));
  } else {
    console.log(`${r.hostname}  score ${r.score ?? "n/a"}  grade ${r.grade}  coverage ${r.coverage}%${r.cappedByCritical ? "  (capped by critical failure)" : ""}`);
    for (const c of r.categories) console.log(`  ${c.category.padEnd(11)} ${c.assessed ? `${c.score}%` : c.applicable ? "not assessed" : "not applicable"}`);
    console.log("Issues:");
    for (const f of issues(r)) console.log(`  [${f.severity}/${f.status}] ${f.id} ${f.title}\n      ${f.evidence}`);
  }
} catch (e) {
  console.error(`Scan refused or failed: ${(e as Error).message}`);
  process.exit(1);
}
