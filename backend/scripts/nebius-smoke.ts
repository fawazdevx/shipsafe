// Proves live Nebius inference: lists models on the account, then analyzes a real scan.
// Usage: NEBIUS_API_KEY=... [NEBIUS_MODEL=...] bun scripts/nebius-smoke.ts [domain]
import { analyze, listModels, nebiusConfigured } from "../src/analyst/analyst";
import { runAssessment } from "../src/scanner/orchestrator";

if (!nebiusConfigured()) {
  console.error("NEBIUS_API_KEY is not set. Add it to backend/.env (see .env.example).");
  process.exit(2);
}
const models = await listModels();
console.log(`Models on this account (${models.length}):\n  ${models.join("\n  ")}`);
const report = await runAssessment(process.argv[2] ?? "example.com");
console.log(`\nScanned ${report.hostname}: score ${report.score}, grade ${report.grade}`);
const a = await analyze(report, { stack: "nextjs" });
console.log(`\nsource=${a.source} model=${a.model ?? "-"}${a.notice ? `\nnotice: ${a.notice}` : ""}`);
console.log(`summary: ${a.summary}`);
for (const p of a.priorities.slice(0, 5)) console.log(`  ${p.rank}. ${p.findingId}: ${p.reason}`);
process.exit(a.source === "nebius" ? 0 : 1);
