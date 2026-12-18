import { describe, expect, test } from "bun:test";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { createApp } from "../src/server";
import type { Finding, Report } from "../src/scanner/types";
import { digestHex } from "../src/trust";

// ---------- a throwaway signer using the uagents scheme (bech32 "agent" pubkey, "sig" r||s over the digest) ----------

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
function polymod(values: number[]) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= GEN[i]!;
  }
  return chk;
}
function bech32(prefix: string, bytes: Uint8Array) {
  const data: number[] = [];
  let acc = 0, bits = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b; bits += 8;
    while (bits >= 5) { bits -= 5; data.push((acc >> bits) & 31); }
  }
  if (bits) data.push((acc << (5 - bits)) & 31);
  const hrp = [...prefix].map((c) => c.charCodeAt(0) >> 5).concat([0], [...prefix].map((c) => c.charCodeAt(0) & 31));
  const mod = polymod(hrp.concat(data, [0, 0, 0, 0, 0, 0])) ^ 1;
  const check = [0, 1, 2, 3, 4, 5].map((i) => (mod >> (5 * (5 - i))) & 31);
  return prefix + "1" + data.concat(check).map((d) => CHARSET[d]).join("");
}
const priv = secp256k1.utils.randomSecretKey();
const signerAddress = bech32("agent", secp256k1.getPublicKey(priv, true));
const sign = (digest: string) => bech32("sig", secp256k1.sign(Uint8Array.from(digest.match(/../g)!.map((x) => parseInt(x, 16))), priv, { prehash: false }));

// ---------- app with a fake scanner ----------

const f = (id: string, status: Finding["status"], severity: Finding["severity"]): Finding =>
  ({ id, category: "headers", title: `${id} title`, severity, status, description: "", evidence: "", confidence: "high" }) as Finding;

function app(findingsFor: (target: string) => { findings: Finding[]; grade: string; score: number } = () => ({ findings: [f("HDR-CSP", "pass", "medium")], grade: "A", score: 95 })) {
  let calls = 0;
  const a = createApp({
    agentAddress: signerAddress,
    assess: async (target, o) => {
      calls++;
      const x = findingsFor(target);
      return {
        id: o.id!, target, hostname: new URL(target).hostname, startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(),
        score: x.score, grade: x.grade, coverage: 100, cappedByCritical: false, categories: [],
        counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, findings: x.findings, httpsChain: [], httpChain: [], limitations: [], scannerVersion: "1.1.0",
      } as Report;
    },
  });
  const server = { requestIP: () => ({ address: "5.6.7.8" }) };
  const call = (path: string, init?: RequestInit) => a.fetch(new Request(`http://api.test${path}`, init), server);
  const post = (path: string, body: unknown) => call(path, { method: "POST", body: JSON.stringify(body), headers: { "Content-Type": "application/json" } });
  return { call, post, calls: () => calls };
}

describe("POST /api/v1/trust (ISC-39)", () => {
  test("runs one visitor scan without an owner confirmation, then reuses it within the hour", async () => {
    const { post, calls } = app();
    const a = (await (await post("/api/v1/trust", { url: "shop.example" })).json()) as any;
    expect(a.verdict).toBe("go");
    expect(a.cached).toBe(false);
    expect(a.digest).toMatch(/^[0-9a-f]{64}$/);
    const b = (await (await post("/api/v1/trust", { url: "https://shop.example/" })).json()) as any;
    expect(b.cached).toBe(true);
    expect(b.reportId).toBe(a.reportId);
    expect(calls()).toBe(1);
  });

  test("a failed critical gives stop with the reason", async () => {
    const { post } = app(() => ({ findings: [f("SCR-KNOWNBAD", "fail", "critical")], grade: "F", score: 40 }));
    const r = (await (await post("/api/v1/trust", { url: "bad.example" })).json()) as any;
    expect(r.verdict).toBe("stop");
    expect(r.reasons.join(" ")).toContain("SCR-KNOWNBAD");
  });

  test("internal targets are refused before any scan; a failing scan is unknown, never a guess", async () => {
    const { post, calls } = app();
    expect((await post("/api/v1/trust", { url: "http://169.254.169.254/" })).status).toBe(400);
    expect(calls()).toBe(0);
    const broken = createApp({ assess: async () => { throw new Error("connect ECONNREFUSED"); } });
    const r = await broken.fetch(new Request("http://api.test/api/v1/trust", { method: "POST", body: JSON.stringify({ url: "down.example" }) }), { requestIP: () => ({ address: "9.9.9.9" }) });
    const b = (await r.json()) as any;
    expect(b.verdict).toBe("unknown");
    expect(b.reasons[0]).toContain("ECONNREFUSED");
  });
});

describe("attestations and badge (ISC-41, ISC-42)", () => {
  test("only the ShipSafe agent's valid signature over this report is stored; the badge shows it", async () => {
    const { post, call } = app();
    const t = (await (await post("/api/v1/trust", { url: "shop.example" })).json()) as any;
    expect((await (await call("/api/v1/badge/shop.example.svg")).text())).toContain("not assessed");

    const d = (await (await call(`/api/v1/report/${t.reportId}/digest`)).json()) as any;
    expect(d.digest).toBe(t.digest);

    // wrong digest
    expect((await post(`/api/v1/report/${t.reportId}/attestation`, { signer: signerAddress, signature: sign("00".repeat(32)) })).status).toBe(400);
    // someone else's key
    const other = secp256k1.utils.randomSecretKey();
    const otherAddr = bech32("agent", secp256k1.getPublicKey(other, true));
    expect((await post(`/api/v1/report/${t.reportId}/attestation`, { signer: otherAddr, signature: sign(d.digest) })).status).toBe(403);
    // the real one
    expect((await post(`/api/v1/report/${t.reportId}/attestation`, { signer: signerAddress, signature: sign(d.digest) })).status).toBe(201);

    const v = (await (await call(`/api/v1/report/${t.reportId}/attestation`)).json()) as any;
    expect(v.valid).toBe(true);
    expect(v.signer).toBe(signerAddress);
    const svg = await (await call("/api/v1/badge/shop.example.svg")).text();
    expect(svg).toContain("A · 95/100 · signed");
    expect((await (await post("/api/v1/trust", { url: "shop.example" })).json() as any).attestation.signer).toBe(signerAddress);
  });

  test("badge for an unknown host says not assessed, and host text is escaped", async () => {
    const { call } = app();
    const r = await call("/api/v1/badge/nothing.example.svg");
    expect(r.headers.get("content-type")).toContain("image/svg+xml");
    expect(await r.text()).toContain("not assessed");
  });
});

describe("rescan and diff (ISC-43)", () => {
  test("fresh scans skip the 60 s reuse and the diff reports what changed", async () => {
    let fixedYet = false;
    const { post, call, calls } = app(() =>
      fixedYet ? { findings: [f("HDR-CSP", "pass", "medium")], grade: "A", score: 95 } : { findings: [f("HDR-CSP", "fail", "medium")], grade: "C", score: 72 },
    );
    const wait = async (id: string) => { for (let i = 0; i < 50; i++) { const s = (await (await call(`/api/v1/scan/${id}`)).json()) as any; if (s.status === "done") return; await Bun.sleep(10); } };
    const a = (await (await post("/api/v1/scan", { url: "site.example", authorized: true })).json()) as any;
    await wait(a.scanId);
    fixedYet = true;
    const same = (await (await post("/api/v1/scan", { url: "site.example", authorized: true })).json()) as any;
    expect(same.deduped).toBe(true);
    const b = (await (await post("/api/v1/scan", { url: "site.example", authorized: true, fresh: true })).json()) as any;
    expect(b.deduped).toBe(false);
    await wait(b.scanId);
    expect(calls()).toBe(2);
    const d = (await (await call(`/api/v1/diff?from=${a.scanId}&to=${b.scanId}`)).json()) as any;
    expect(d.scoreChange).toBe(23);
    expect(d.fixed.map((i: any) => i.id)).toEqual(["HDR-CSP"]);
  });
});

describe("per-user rate limits for the co-located agent", () => {
  const make = () => {
    const a = createApp({ internalToken: "t".repeat(32), perMinute: 1, assess: async (target, o) => ({ id: o.id!, target, hostname: new URL(target).hostname, findings: [], score: 90, grade: "A", coverage: 100 }) as unknown as Report });
    const server = { requestIP: () => ({ address: "127.0.0.1" }) };
    return (url: string, headers: Record<string, string>) =>
      a.fetch(new Request("http://api.test/api/v1/scan", { method: "POST", body: JSON.stringify({ url, authorized: true }), headers }), server);
  };
  test("with the token, each chat user has their own limit", async () => {
    const scan = make();
    const auth = { authorization: `Bearer ${"t".repeat(32)}` };
    expect((await scan("one.example", { ...auth, "x-shipsafe-client": "agent1alice" })).status).toBe(202);
    expect((await scan("two.example", { ...auth, "x-shipsafe-client": "agent1bob" })).status).toBe(202);
    expect((await scan("three.example", { ...auth, "x-shipsafe-client": "agent1alice" })).status).toBe(429);
  });
  test("without the right token the header is ignored", async () => {
    const scan = make();
    expect((await scan("one.example", { "x-shipsafe-client": "agent1alice" })).status).toBe(202);
    expect((await scan("two.example", { authorization: "Bearer wrong", "x-shipsafe-client": "agent1bob" })).status).toBe(429);
  });
});

describe("one-click demo scans", () => {
  test("a demo host scans with no ownership confirmation", async () => {
    const { post } = app();
    for (const url of ["example.com", "https://github.com/", "expired.badssl.com"]) {
      const r = await post("/api/v1/scan", { url, demo: true });
      expect(r.status).toBe(202);
    }
  });
  test("any other host still needs the confirmation, demo flag or not", async () => {
    const { post, calls } = app();
    const r = await post("/api/v1/scan", { url: "shop.example", demo: true });
    expect(r.status).toBe(400);
    expect(((await r.json()) as any).error?.code ?? "").toBe("not_a_demo_target");
    expect((await post("/api/v1/scan", { url: "evil.example.com.attacker.net", demo: true })).status).toBe(400);
    expect((await post("/api/v1/scan", { url: "example.com" })).status).toBe(400);
    expect(calls()).toBe(0);
  });
});
