import { describe, expect, test } from "bun:test";
import type { Finding, Report } from "../src/scanner/types";
import { bech32Decode, canonical, diffReports, digestHex, isRegression, verdictOf, verifyAgentSignature, type Verdict } from "../src/trust";

const f = (id: string, status: Finding["status"], severity: Finding["severity"] = "medium"): Finding =>
  ({ id, category: "headers", title: `${id} title`, severity, status, description: "", evidence: "", confidence: "high" }) as Finding;

const report = (over: Partial<Report> = {}): Report =>
  ({
    id: "11111111-1111-1111-1111-111111111111",
    target: "https://shop.example/",
    hostname: "shop.example",
    startedAt: "2026-12-17T00:00:00.000Z",
    finishedAt: "2026-12-17T00:00:02.000Z",
    score: 92,
    grade: "A",
    coverage: 100,
    cappedByCritical: false,
    categories: [],
    counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    findings: [f("HDR-CSP", "pass"), f("HDR-HSTS", "pass", "high")],
    httpsChain: [],
    httpChain: [],
    limitations: [],
    scannerVersion: "1.1.0",
    ...over,
  }) as Report;

// Made by uagents_core Identity.from_seed(<throwaway test seed>).sign_digest(...): agent/scripts/sign_fixture.py
const FIXTURE = {
  address: "agent1qgeqkw7p9rh5m3zr2wtn4u74enmdla0msgfjd6rq8sgz20nd4clv6lwnxe7",
  digest: "f1513433d96802dec701995210112c026ed34ec4b600de946a2c6a05b4a9e921",
  signature: "sig108a5upfknw4xyk65z0mhm4ln09y6dte5csg6t5g4ujt0z30ku6qnlrmrkmuphg0eddlamnryghll2dzs0xgtygrw9e7lm6m98y5gteqeyq6zq",
};

describe("verdict (ISC-38)", () => {
  test.each([
    ["clean A", report(), "go"],
    ["failed high", report({ findings: [f("TLS-001", "fail", "high")] }), "stop"],
    ["failed critical", report({ findings: [f("SCR-KNOWNBAD", "fail", "critical")] }), "stop"],
    ["grade F", report({ grade: "F", score: 41 }), "stop"],
    ["incomplete", report({ grade: "Incomplete", coverage: 40 }), "stop"],
    ["failed medium on an A", report({ findings: [f("HDR-CSP", "fail")] }), "caution"],
    ["grade D, nothing failed above low", report({ grade: "D", score: 61, findings: [f("POL-COOP", "warning", "low")] }), "caution"],
    ["warning-only high stays go", report({ findings: [f("HDR-HSTS", "warning", "high")] }), "go"],
  ] as [string, Report, Verdict][])("%s -> %s", (_n, r, v) => {
    const out = verdictOf(r);
    expect(out.verdict).toBe(v);
    expect(out.reasons.length).toBeGreaterThan(0);
  });
});

describe("digest (ISC-40)", () => {
  test("same facts, same digest; explanatory text and finding order do not matter", () => {
    const a = report();
    const b = report({ findings: [...a.findings].reverse().map((x) => ({ ...x, description: "reworded" })) });
    expect(digestHex(a)).toBe(digestHex(b));
    expect(digestHex(a)).toMatch(/^[0-9a-f]{64}$/);
  });
  test("one status changed, different digest", () => {
    expect(digestHex(report())).not.toBe(digestHex(report({ findings: [f("HDR-CSP", "fail"), f("HDR-HSTS", "pass", "high")] })));
  });
  test("canonical form carries score, grade and scanner version", () => {
    expect(canonical(report())).toContain('"grade":"A"');
    expect(canonical(report())).toContain('"scannerVersion":"1.1.0"');
  });
});

describe("diff (ISC-43)", () => {
  const a = report({ id: "a", score: 60, grade: "D", findings: [f("HDR-CSP", "fail"), f("HDR-XFO", "fail"), f("POL-COOP", "pass", "low")] });
  const b = report({ id: "b", score: 75, grade: "C", findings: [f("HDR-CSP", "pass"), f("HDR-XFO", "fail"), f("POL-COOP", "warning", "low")] });
  test("fixed, regressed and still failing are separated with the score change", () => {
    const d = diffReports(a, b);
    expect(d.scoreChange).toBe(15);
    expect(d.fixed.map((i) => i.id)).toEqual(["HDR-CSP"]);
    expect(d.stillFailing.map((i) => i.id)).toEqual(["HDR-XFO"]);
    expect(d.regressed.map((i) => i.id)).toEqual(["POL-COOP"]);
  });
  test("a warning-only regression with a higher score does not alert; a new fail does", () => {
    expect(isRegression(diffReports(a, b))).toBe(false);
    const c = report({ id: "c", score: 75, grade: "C", findings: [...b.findings, f("HDR-HSTS", "fail", "high")] });
    expect(isRegression(diffReports(b, c))).toBe(true);
    expect(isRegression(diffReports(b, report({ id: "d", score: 70, findings: b.findings })))).toBe(true);
  });
});

describe("Fetch.ai signatures (ISC-41)", () => {
  test("a signature made by uagents verifies", () => {
    expect(verifyAgentSignature(FIXTURE.address, FIXTURE.digest, FIXTURE.signature)).toBe(true);
  });
  test("another digest, another address, or a tampered signature is refused", () => {
    expect(verifyAgentSignature(FIXTURE.address, FIXTURE.digest.replace(/^f/, "e"), FIXTURE.signature)).toBe(false);
    expect(verifyAgentSignature("agent1qt0tze9y0xd7ljt4lezzrvulju44nxt8llw8xlcsukk4wsx4q92rupwclpm", FIXTURE.digest, FIXTURE.signature)).toBe(false);
    const tampered = FIXTURE.signature.slice(0, 20) + (FIXTURE.signature[20] === "q" ? "p" : "q") + FIXTURE.signature.slice(21);
    expect(verifyAgentSignature(FIXTURE.address, FIXTURE.digest, tampered)).toBe(false);
    expect(verifyAgentSignature(FIXTURE.address, "not-a-digest", FIXTURE.signature)).toBe(false);
  });
  test("bech32 decodes the real agent address to a 33-byte key", () => {
    const d = bech32Decode("agent1qt0tze9y0xd7ljt4lezzrvulju44nxt8llw8xlcsukk4wsx4q92rupwclpm");
    expect(d.prefix).toBe("agent");
    expect(d.bytes.length).toBe(33);
  });
});
