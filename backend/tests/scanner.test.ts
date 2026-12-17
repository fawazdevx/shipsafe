import { describe, expect, test } from "bun:test";
import { runAssessment } from "../src/scanner/orchestrator";
import { SafeClient, nodeTransport, type RawResponse, type Transport } from "../src/scanner/http";
import { isPublicIp, parseTarget, resolveSafe, type Resolver } from "../src/scanner/target";
import { score } from "../src/scanner/scoring";
import { tlsFindings, type TlsInfo, type TlsProbe } from "../src/scanner/tls";
import { cookieFindings, parseSetCookie } from "../src/scanner/cookies";
import { headerFindings } from "../src/scanner/headers";
import { finding, TargetError, type Finding } from "../src/scanner/types";

// ---------- fixtures ----------

const PUBLIC_IP = "93.184.215.14";
const publicResolver: Resolver = async () => [PUBLIC_IP];

const GOOD_HEADERS: [string, string][] = [
  ["strict-transport-security", "max-age=31536000; includeSubDomains"],
  ["content-security-policy", "default-src 'self'; script-src 'self'; frame-ancestors 'none'"],
  ["x-content-type-options", "nosniff"],
  ["x-frame-options", "DENY"],
  ["referrer-policy", "strict-origin-when-cross-origin"],
  ["permissions-policy", "camera=()"],
  ["cross-origin-opener-policy", "same-origin"],
  ["cross-origin-resource-policy", "same-origin"],
];

const res = (status: number, headers: [string, string][] = [], body = ""): RawResponse => ({
  status,
  headers,
  bodyBytes: body.length,
  truncated: false,
  bodyText: body,
});

/** Route table keyed by full URL; records every connection's pinned IP. */
function routes(table: Record<string, RawResponse | Error>) {
  const calls: { url: string; ip: string }[] = [];
  const transport: Transport = async ({ url, ip }) => {
    calls.push({ url: url.href, ip });
    const r = table[url.href];
    if (!r) throw Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" });
    if (r instanceof Error) throw r;
    return r;
  };
  return { transport, calls };
}

const goodTls: TlsProbe = async (): Promise<TlsInfo> => ({
  connected: true,
  authorized: true,
  protocol: "TLSv1.3",
  subjectCN: "example.com",
  issuer: "Let's Encrypt — R11",
  validFrom: "Jan 1 00:00:00 2026 GMT",
  validTo: new Date(Date.now() + 80 * 86400000).toUTCString(),
  san: "DNS:example.com",
});

const byId = (fs: Finding[], id: string) => fs.find((f) => f.id === id)!;

// ---------- target validation / SSRF ----------

describe("target validation", () => {
  test("normalizes a bare domain to https", () => {
    expect(parseTarget("Example.com").href).toBe("https://example.com/");
  });

  test.each([
    ["ftp://example.com", "invalid_url"],
    ["javascript:alert(1)", "invalid_url"],
    ["https://user:pass@example.com", "invalid_url"],
    ["https://example.com:8443", "blocked_port"],
    ["http://example.com:22", "blocked_port"],
    ["http://localhost", "blocked_address"],
    ["http://app.localhost", "blocked_address"],
    ["http://printer.local", "blocked_address"],
    ["http://metadata.google.internal", "blocked_address"],
    ["http://127.0.0.1", "blocked_address"],
    ["http://169.254.169.254/latest/meta-data", "blocked_address"],
    ["http://[::1]/", "blocked_address"],
    ["http://2130706433/", "blocked_address"], // decimal 127.0.0.1, URL parser normalizes it
    ["http://0x7f.1/", "blocked_address"],
    ["not a url at all", "invalid_url"],
    ["", "invalid_url"],
  ])("rejects %s", (input, code) => {
    try {
      parseTarget(input);
      throw new Error("accepted");
    } catch (e) {
      expect(e).toBeInstanceOf(TargetError);
      expect((e as TargetError).code).toBe(code as TargetError["code"]);
    }
  });

  test.each([
    "10.0.0.1", "172.16.5.4", "192.168.1.1", "127.0.0.1", "0.0.0.0", "100.64.0.1",
    "169.254.169.254", "224.0.0.1", "255.255.255.255", "198.18.0.1",
    "::1", "::", "fe80::1", "fc00::1", "fd00:ec2::254", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
    "64:ff9b::a00:1", "ff02::1", "2001:db8::1",
  ])("classifies %s as non-public", (ip) => expect(isPublicIp(ip)).toBe(false));

  test.each(["93.184.215.14", "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])("classifies %s as public", (ip) =>
    expect(isPublicIp(ip)).toBe(true),
  );

  test("rejects a domain if ANY resolved address is private", async () => {
    const r: Resolver = async () => ["93.184.215.14", "10.0.0.5"];
    await expect(resolveSafe("evil.example", r)).rejects.toThrow(/private or reserved/);
  });

  test("rejects a domain resolving to the cloud metadata address", async () => {
    await expect(runAssessment("rebind.example", { resolver: async () => ["169.254.169.254"] })).rejects.toThrow(
      /private or reserved/,
    );
  });

  test("DNS failure is reported, not swallowed", async () => {
    await expect(resolveSafe("nx.example", async () => { throw new Error("ENOTFOUND"); })).rejects.toThrow(/Could not resolve/);
  });
});

describe("DNS rebinding and redirects", () => {
  test("connection is pinned to the validated IP, and a rebind to private on a later lookup is refused", async () => {
    let n = 0;
    const flipping: Resolver = async () => (n++ === 0 ? [PUBLIC_IP] : ["127.0.0.1"]);
    const { transport, calls } = routes({ "https://site.example/": res(200) });
    const client = new SafeClient({ resolver: flipping, transport });
    const first = await client.get(new URL("https://site.example/"));
    expect(first.ip).toBe(PUBLIC_IP);
    await expect(client.get(new URL("https://site.example/"))).rejects.toThrow(/private or reserved/);
    expect(calls.every((c) => c.ip === PUBLIC_IP)).toBe(true);
    expect(calls).toHaveLength(1);
  });

  test("redirect to an internal host is not followed", async () => {
    const resolver: Resolver = async (h) => (h === "internal.example" ? ["10.1.2.3"] : [PUBLIC_IP]);
    const { transport, calls } = routes({
      "https://site.example/": res(302, [["location", "http://internal.example/admin"]]),
    });
    const chain = await new SafeClient({ resolver, transport }).chain(new URL("https://site.example/"));
    expect(chain.blockedHop).toBe("http://internal.example/admin");
    expect(calls.map((c) => c.url)).toEqual(["https://site.example/"]);
  });

  test.each([
    "http://127.0.0.1/",
    "http://169.254.169.254/latest/meta-data/",
    "https://site.example:8080/",
    "file:///etc/passwd",
  ])("redirect to %s is not followed", async (loc) => {
    const { transport, calls } = routes({ "https://site.example/": res(301, [["location", loc]]) });
    const chain = await new SafeClient({ resolver: publicResolver, transport }).chain(new URL("https://site.example/"));
    expect(chain.final).toBeUndefined();
    expect(calls).toHaveLength(1);
  });

  test("redirect depth is capped", async () => {
    const table: Record<string, RawResponse> = {};
    for (let i = 0; i < 10; i++) table[`https://site.example/${i}`] = res(302, [["location", `/${i + 1}`]]);
    const { transport, calls } = routes(table);
    const chain = await new SafeClient({ resolver: publicResolver, transport, maxRedirects: 5 }).chain(new URL("https://site.example/0"));
    expect(chain.tooManyRedirects).toBe(true);
    expect(calls.length).toBe(6);
  });

  test("redirect loop is detected", async () => {
    const { transport } = routes({
      "https://site.example/a": res(302, [["location", "/b"]]),
      "https://site.example/b": res(302, [["location", "/a"]]),
    });
    const chain = await new SafeClient({ resolver: publicResolver, transport }).chain(new URL("https://site.example/a"));
    expect(chain.loop).toBe(true);
  });
});

// ---------- real sockets: timeout and size limit ----------

describe("transport limits (local fixture, transport called directly)", () => {
  test("response size is capped", async () => {
    const big = "x".repeat(2 * 1024 * 1024);
    const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response(big) });
    try {
      const r = await nodeTransport({
        url: new URL(`http://fixture.test:${server.port}/`),
        ip: "127.0.0.1",
        timeoutMs: 5000,
        maxBytes: 64 * 1024,
        wantBody: true,
      });
      expect(r.truncated).toBe(true);
      expect((r.bodyText ?? "").length).toBeLessThanOrEqual(64 * 1024);
    } finally {
      server.stop(true);
    }
  });

  test("slow server times out", async () => {
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: () => new Promise<Response>((r) => setTimeout(() => r(new Response("late")), 3000)),
    });
    try {
      const t0 = Date.now();
      await expect(
        nodeTransport({ url: new URL(`http://fixture.test:${server.port}/`), ip: "127.0.0.1", timeoutMs: 300, maxBytes: 1024, wantBody: false }),
      ).rejects.toThrow(/timed out|socket hang up|abort/i);
      expect(Date.now() - t0).toBeLessThan(2500);
    } finally {
      server.stop(true);
    }
  });

  test("Host header carries the hostname while the socket goes to the pinned IP", async () => {
    let seenHost = "";
    let seenCookie: string | null = "unset";
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: (req) => {
        seenHost = req.headers.get("host") ?? "";
        seenCookie = req.headers.get("cookie");
        return new Response("ok");
      },
    });
    try {
      await nodeTransport({ url: new URL(`http://fixture.test:${server.port}/`), ip: "127.0.0.1", timeoutMs: 3000, maxBytes: 1024, wantBody: false });
      expect(seenHost).toBe(`fixture.test:${server.port}`);
      expect(seenCookie).toBeNull(); // never forwards cookies
    } finally {
      server.stop(true);
    }
  });
});

// ---------- checks ----------

describe("checks via full assessment", () => {
  test("well-configured site passes HTTPS, headers and redirect checks", async () => {
    const { transport } = routes({
      "https://good.example/": res(200, GOOD_HEADERS),
      "http://good.example/": res(301, [["location", "https://good.example/"]]),
      "https://good.example/.well-known/security.txt": res(200, [], "Contact: mailto:sec@good.example\n"),
    });
    const r = await runAssessment("good.example", { resolver: publicResolver, transport, tlsProbe: goodTls });
    for (const id of ["HTTPS-001", "HTTPS-002", "HTTPS-003", "TLS-001", "TLS-002", "TLS-003", "HDR-HSTS", "HDR-CSP", "HDR-XCTO", "HDR-XFO", "POL-SECURITYTXT", "RED-002"]) {
      expect(byId(r.findings, id).status).toBe("pass");
    }
    expect(r.grade).toBe("A");
    expect(r.coverage).toBe(100);
  });

  test("HTTP serving content without redirect fails HTTPS-002; missing headers fail", async () => {
    const { transport } = routes({
      "https://bare.example/": res(200, [["server", "nginx/1.18.0"], ["x-powered-by", "Express"]]),
      "http://bare.example/": res(200),
    });
    const r = await runAssessment("bare.example", { resolver: publicResolver, transport, tlsProbe: goodTls });
    expect(byId(r.findings, "HTTPS-002").status).toBe("fail");
    expect(byId(r.findings, "HDR-HSTS").title).toMatch(/missing/);
    expect(byId(r.findings, "HDR-CSP").status).toBe("fail");
    expect(byId(r.findings, "DISC-SERVER").status).toBe("warning");
    expect(byId(r.findings, "DISC-SERVER").evidence).toContain("nginx/1.18.0");
    expect(byId(r.findings, "DISC-POWEREDBY").status).toBe("warning");
  });

  test("downgrade redirect from HTTPS to HTTP fails HTTPS-003", async () => {
    const { transport } = routes({
      "https://down.example/": res(302, [["location", "http://down.example/home"]]),
      "http://down.example/home": res(200),
      "http://down.example/": res(301, [["location", "https://down.example/"]]),
    });
    const r = await runAssessment("down.example", { resolver: publicResolver, transport, tlsProbe: goodTls });
    expect(byId(r.findings, "HTTPS-003").status).toBe("fail");
  });

  test("HTTPS unreachable marks HTTPS-001 failed, never passed", async () => {
    const { transport } = routes({ "http://nohttps.example/": res(200) });
    const r = await runAssessment("nohttps.example", {
      resolver: publicResolver,
      transport,
      tlsProbe: async () => ({ connected: false, authorized: false, error: "ECONNREFUSED" }),
    });
    expect(byId(r.findings, "HTTPS-001").status).toBe("fail");
    expect(byId(r.findings, "TLS-001").status).toBe("fail");
    expect(byId(r.findings, "TLS-002").status).toBe("not_assessed");
    expect(r.score).toBeLessThanOrEqual(40);
  });
});

describe("headers: missing vs misconfigured", () => {
  test.each([
    [[["x-content-type-options", "sniff"]], "HDR-XCTO", "misconfigured"],
    [[], "HDR-XCTO", "missing"],
    [[["x-frame-options", "ALLOW-FROM https://a.example"]], "HDR-XFO", "ALLOW-FROM"],
    [[["x-frame-options", "GOFORIT"]], "HDR-XFO", "misconfigured"],
    [[["strict-transport-security", "max-age=0"]], "HDR-HSTS", "disabled"],
    [[["strict-transport-security", "includeSubDomains"]], "HDR-HSTS", "misconfigured"],
    [[["strict-transport-security", "max-age=3600"]], "HDR-HSTS", "short"],
    [[["content-security-policy", "default-src * 'unsafe-inline' 'unsafe-eval'"]], "HDR-CSP", "weak"],
    [[["content-security-policy-report-only", "default-src 'self'"]], "HDR-CSP", "report-only"],
  ] as [[string, string][], string, string][])("%j -> %s %s", (headers, id, word) => {
    const f = byId(headerFindings(res(200, headers), true), id);
    expect(f.status).not.toBe("pass");
    expect(f.title.toLowerCase()).toContain(word.toLowerCase());
  });

  test("CSP with nonce is not flagged for unsafe-inline", () => {
    const f = byId(headerFindings(res(200, [["content-security-policy", "script-src 'nonce-abc' 'unsafe-inline' 'strict-dynamic'; object-src 'none'"]]), true), "HDR-CSP");
    expect(f.status).toBe("pass");
  });
});

describe("TLS", () => {
  const base: TlsInfo = { connected: true, authorized: true, protocol: "TLSv1.3", validTo: "", san: "DNS:a.example" };
  test("expired certificate fails critical", () => {
    const f = byId(tlsFindings({ ...base, validTo: "Jan 1 00:00:00 2020 GMT" }, "a.example"), "TLS-002");
    expect([f.status, f.severity]).toEqual(["fail", "critical"]);
  });
  test("certificate expiring in 10 days fails high", () => {
    const f = byId(tlsFindings({ ...base, validTo: new Date(Date.now() + 10 * 86400000).toUTCString() }, "a.example"), "TLS-002");
    expect([f.status, f.severity]).toEqual(["fail", "high"]);
  });
  test("hostname mismatch fails TLS-003", () => {
    const f = byId(tlsFindings({ ...base, validTo: new Date(Date.now() + 90 * 86400000).toUTCString(), hostnameError: "Host: b.example is not in the cert's altnames" }, "b.example"), "TLS-003");
    expect(f.status).toBe("fail");
  });
  test("untrusted chain fails TLS-001", () => {
    const f = byId(tlsFindings({ ...base, authorized: false, authError: "SELF_SIGNED_CERT_IN_CHAIN", validTo: new Date(Date.now() + 90 * 86400000).toUTCString() }, "a.example"), "TLS-001");
    expect(f.status).toBe("fail");
    expect(f.evidence).toContain("SELF_SIGNED");
  });
  test("TLS 1.0 fails TLS-004", () => {
    expect(byId(tlsFindings({ ...base, protocol: "TLSv1", validTo: new Date(Date.now() + 90 * 86400000).toUTCString() }, "a.example"), "TLS-004").status).toBe("fail");
  });
});

describe("cookies", () => {
  const SECRET = "s3cr3t-session-value-DO-NOT-LEAK";
  test("flags missing Secure/HttpOnly/SameSite on a session cookie and never records the value", async () => {
    const { transport } = routes({
      "https://ck.example/": res(200, [
        ["set-cookie", `sessionid=${SECRET}; Path=/`],
        ["set-cookie", "theme=dark; Secure; SameSite=Lax"],
      ]),
      "http://ck.example/": res(301, [["location", "https://ck.example/"]]),
    });
    const r = await runAssessment("ck.example", { resolver: publicResolver, transport, tlsProbe: goodTls });
    expect(byId(r.findings, "COOKIE-SECURE").status).toBe("fail");
    expect(byId(r.findings, "COOKIE-SECURE").severity).toBe("high");
    expect(byId(r.findings, "COOKIE-HTTPONLY").status).toBe("fail");
    expect(byId(r.findings, "COOKIE-SAMESITE").status).toBe("warning");
    expect(JSON.stringify(r)).not.toContain(SECRET);
  });

  test("SameSite=None without Secure fails", () => {
    const f = byId(cookieFindings([res(200, [["set-cookie", "x=1; SameSite=None"]])]), "COOKIE-SAMESITE");
    expect(f.status).toBe("fail");
  });

  test("long-lived auth cookie warns", () => {
    const f = byId(cookieFindings([res(200, [["set-cookie", "auth_token=1; Secure; HttpOnly; SameSite=Lax; Max-Age=99999999"]])]), "COOKIE-LIFETIME");
    expect(f.status).toBe("warning");
  });

  test("no cookies is not applicable, not a pass", () => {
    const fs = cookieFindings([res(200)]);
    expect(fs[0]!.status).toBe("not_applicable");
  });

  test("parser drops the value", () => {
    const m = parseSetCookie(`sid=${SECRET}; HttpOnly`);
    expect(JSON.stringify(m)).not.toContain(SECRET);
  });
});

describe("scoring", () => {
  const mk = (id: string, category: Finding["category"], severity: Finding["severity"], status: Finding["status"]) =>
    finding({ id, category, title: id, severity, status, description: "", evidence: "" });

  test("is deterministic", () => {
    const fs = [mk("a", "headers", "medium", "fail"), mk("b", "headers", "low", "pass"), mk("c", "tls", "critical", "pass")];
    expect(score(fs)).toEqual(score(structuredClone(fs)));
  });

  test("original seven weights sum to 100; scripts adds 10 (weights are normalised over assessed categories)", async () => {
    const { CATEGORY_WEIGHTS } = await import("../src/scanner/scoring");
    const { scripts, ...original } = CATEGORY_WEIGHTS;
    expect(Object.values(original).reduce((a, b) => a + b, 0)).toBe(100);
    expect(scripts).toBe(10);
  });

  test("not_assessed lowers coverage and never counts as a pass", () => {
    const all = (["https", "tls", "headers", "cookies", "disclosure", "policies", "redirects"] as const).map((c) => mk(c, c, "high", "pass"));
    const full = score(all);
    const partial = score(all.map((f) => (f.category === "tls" || f.category === "headers" ? { ...f, status: "not_assessed" as const } : f)));
    expect(full.coverage).toBe(100);
    expect(partial.coverage).toBe(55);
    expect(partial.grade).toBe("Incomplete");
    expect(partial.categories.find((c) => c.category === "tls")!.assessed).toBe(false);
  });

  test("a failed critical caps the score at 40", () => {
    const fs = [mk("x", "tls", "critical", "fail"), ...Array.from({ length: 30 }, (_, i) => mk(`p${i}`, "headers", "high", "pass"))];
    const s = score(fs);
    expect(s.score).toBe(40);
    expect(s.cappedByCritical).toBe(true);
  });

  test("warning earns half", () => {
    const s = score([mk("w", "headers", "medium", "warning")]);
    expect(s.categories.find((c) => c.category === "headers")!.score).toBe(50);
  });
});

describe("report schema", () => {
  test("every finding has the required fields", async () => {
    const { transport } = routes({ "https://s.example/": res(200), "http://s.example/": res(200) });
    const r = await runAssessment("s.example", { resolver: publicResolver, transport, tlsProbe: goodTls });
    for (const f of r.findings) {
      for (const k of ["id", "category", "title", "severity", "status", "description", "evidence", "impact", "recommendation", "remediation", "confidence"]) {
        expect(f).toHaveProperty(k);
      }
    }
    expect(r.limitations.length).toBeGreaterThan(0);
    expect(new Set(r.findings.map((f) => f.id)).size).toBe(r.findings.length);
  });
});
