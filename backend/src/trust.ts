// Trust layer: deterministic verdicts, report digests, report diffs and Fetch.ai signature checks.
// Nothing here calls a model. Every output is a pure function of a stored report.

import { secp256k1 } from "@noble/curves/secp256k1.js";
import type { Finding, Report, Severity } from "./scanner/types";

// ---------- verdict (ISC-38) ----------

export type Verdict = "go" | "caution" | "stop";

export interface TrustVerdict {
  verdict: Verdict;
  reasons: string[];
}

const failed = (r: Report, sev: Severity[]) => r.findings.filter((f) => f.status === "fail" && sev.includes(f.severity));

/**
 * stop:    any failed critical or high check, or grade F / Incomplete.
 * caution: grade C or D, or any failed medium check.
 * go:      otherwise.
 */
export function verdictOf(r: Report): TrustVerdict {
  const serious = failed(r, ["critical", "high"]);
  if (serious.length || r.grade === "F" || r.grade === "Incomplete") {
    const reasons = serious.map((f) => `${f.severity}: ${f.title}`);
    if (r.grade === "F") reasons.push(`overall grade F (${r.score}/100)`);
    if (r.grade === "Incomplete") reasons.push(`assessment incomplete (coverage ${r.coverage}%)`);
    return { verdict: "stop", reasons };
  }
  const medium = failed(r, ["medium"]);
  if (medium.length || r.grade === "C" || r.grade === "D") {
    const reasons = medium.map((f) => `medium: ${f.title}`);
    if (r.grade === "C" || r.grade === "D") reasons.push(`overall grade ${r.grade} (${r.score}/100)`);
    return { verdict: "caution", reasons };
  }
  return { verdict: "go", reasons: [`grade ${r.grade} (${r.score}/100), no failed critical, high or medium checks`] };
}

// ---------- canonical digest (ISC-40) ----------

/** The signed facts of a report, in a fixed order. Explanatory text is left out on purpose. */
export function canonical(r: Report): string {
  const findings = [...r.findings]
    .map((f) => [f.id, f.status, f.severity] as const)
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return JSON.stringify({
    v: 1,
    id: r.id,
    target: r.target,
    finishedAt: r.finishedAt,
    scannerVersion: r.scannerVersion,
    score: r.score,
    grade: r.grade,
    coverage: r.coverage,
    findings,
  });
}

export function digestHex(r: Report): string {
  return new Bun.CryptoHasher("sha256").update(canonical(r)).digest("hex");
}

// ---------- diff (ISC-43) ----------

export interface DiffItem {
  id: string;
  title: string;
  severity: Severity;
  before: Finding["status"] | "absent";
  after: Finding["status"] | "absent";
}

export interface ReportDiff {
  from: string;
  to: string;
  hostname: string;
  scoreBefore: number | null;
  scoreAfter: number | null;
  scoreChange: number | null;
  gradeBefore: string;
  gradeAfter: string;
  fixed: DiffItem[];
  regressed: DiffItem[];
  stillFailing: DiffItem[];
}

const bad = (s: Finding["status"] | "absent") => s === "fail" || s === "warning";

export function diffReports(a: Report, b: Report): ReportDiff {
  const before = new Map(a.findings.map((f) => [f.id, f]));
  const after = new Map(b.findings.map((f) => [f.id, f]));
  const ids = [...new Set([...before.keys(), ...after.keys()])].sort();
  const out: ReportDiff = {
    from: a.id,
    to: b.id,
    hostname: b.hostname,
    scoreBefore: a.score,
    scoreAfter: b.score,
    scoreChange: a.score === null || b.score === null ? null : b.score - a.score,
    gradeBefore: a.grade,
    gradeAfter: b.grade,
    fixed: [],
    regressed: [],
    stillFailing: [],
  };
  for (const id of ids) {
    const x = before.get(id);
    const y = after.get(id);
    const item: DiffItem = {
      id,
      title: (y ?? x)!.title,
      severity: (y ?? x)!.severity,
      before: x?.status ?? "absent",
      after: y?.status ?? "absent",
    };
    if (bad(item.before) && item.after === "pass") out.fixed.push(item);
    else if (!bad(item.before) && bad(item.after)) out.regressed.push(item);
    else if (bad(item.before) && bad(item.after)) out.stillFailing.push(item);
  }
  return out;
}

/** True when a watcher should tell the owner: the score fell or a check newly fails. */
export function isRegression(d: ReportDiff): boolean {
  return (d.scoreChange !== null && d.scoreChange < 0) || d.regressed.some((i) => i.after === "fail");
}

// ---------- Fetch.ai signatures (ISC-41) ----------

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

function polymod(values: number[]): number {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= GEN[i]!;
  }
  return chk;
}

/** Bech32 (BIP-173) decode without the 90-character limit, as uagents_core uses it for signatures. */
export function bech32Decode(s: string): { prefix: string; bytes: Uint8Array } {
  if (s !== s.toLowerCase() && s !== s.toUpperCase()) throw new Error("mixed case");
  const str = s.toLowerCase();
  const pos = str.lastIndexOf("1");
  if (pos < 1 || pos + 7 > str.length) throw new Error("bad separator");
  const prefix = str.slice(0, pos);
  const data: number[] = [];
  for (const c of str.slice(pos + 1)) {
    const v = CHARSET.indexOf(c);
    if (v < 0) throw new Error("bad character");
    data.push(v);
  }
  const hrp = [...prefix].map((c) => c.charCodeAt(0) >> 5).concat([0], [...prefix].map((c) => c.charCodeAt(0) & 31));
  if (polymod(hrp.concat(data)) !== 1) throw new Error("bad checksum");
  // 5-bit groups -> bytes, no padding allowed beyond 4 bits
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  for (const v of data.slice(0, -6)) {
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  if (bits >= 5 || (acc & ((1 << bits) - 1)) !== 0) throw new Error("bad padding");
  return { prefix, bytes: Uint8Array.from(out) };
}

const hexBytes = (h: string) => Uint8Array.from(h.match(/../g)!.map((x) => parseInt(x, 16)));

/** Same check as uagents_core Identity.verify_digest: secp256k1 ECDSA over the raw 32-byte digest. */
export function verifyAgentSignature(address: string, digest: string, signature: string): boolean {
  try {
    if (!/^[0-9a-f]{64}$/.test(digest)) return false;
    const pk = bech32Decode(address);
    const sig = bech32Decode(signature);
    if (pk.prefix !== "agent" || pk.bytes.length !== 33) return false;
    if (sig.prefix !== "sig" || sig.bytes.length !== 64) return false;
    return secp256k1.verify(sig.bytes, hexBytes(digest), pk.bytes, { prehash: false, lowS: false });
  } catch {
    return false;
  }
}
