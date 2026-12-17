import { describe, expect, test } from "bun:test";
import { runAssessment } from "../src/scanner/orchestrator";
import type { RawResponse, Transport } from "../src/scanner/http";
import { scriptFindings, siteOf, thirdPartyScripts } from "../src/scanner/scripts";
import { score } from "../src/scanner/scoring";
import type { TlsProbe } from "../src/scanner/tls";

const html = (body: string): RawResponse => ({ status: 200, headers: [["content-type", "text/html; charset=utf-8"]], bodyBytes: body.length, truncated: false, bodyText: body });
const page = new URL("https://www.shop.example.com/checkout");
const byId = (fs: ReturnType<typeof scriptFindings>, id: string) => fs.find((f) => f.id === id)!;

const PAGE = `
<script src="/app.js"></script>
<script src="https://cdn.example.com/vendor.js"></script>
<!-- <script src="https://commented.example.net/x.js"></script> -->
<script async src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>
<script src='https://cdn.jsdelivr.net/npm/lib@1.0.0/lib.min.js' integrity="sha384-abc" crossorigin="anonymous"></script>
<script src=https://js.stripe.com/v3></script>
<script>inline()</script>
<script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>`;

describe("third-party scripts (ISC-33..36)", () => {
  test("siteOf handles subdomains and two-part suffixes", () => {
    expect(siteOf("www.shop.example.com")).toBe("example.com");
    expect(siteOf("shop.example.co.uk")).toBe("example.co.uk");
    expect(siteOf("example.com.ng")).toBe("example.com.ng");
  });

  test("lists exactly the third-party scripts: first-party, inline, commented and duplicates skipped", () => {
    const s = thirdPartyScripts(PAGE, page);
    expect(s.map((x) => x.host)).toEqual(["www.googletagmanager.com", "cdn.jsdelivr.net", "js.stripe.com"]);
    expect(s.map((x) => x.integrity)).toEqual([false, true, false]);
  });

  test("scripts without SRI give one warning naming each", () => {
    const f = byId(scriptFindings(html(PAGE), page), "SCR-SRI");
    expect(f.status).toBe("warning");
    expect(f.title).toBe("2 of 3 third-party scripts load without integrity checks");
    expect(f.evidence).toContain("js.stripe.com");
    expect(f.evidence).not.toContain("jsdelivr");
  });

  test("all scripts with SRI pass", () => {
    const f = byId(scriptFindings(html(`<script src="https://cdn.jsdelivr.net/a.js" integrity="sha384-x"></script>`), page), "SCR-SRI");
    expect(f.status).toBe("pass");
  });

  test("polyfill.io and its sibling CDNs fail critical", () => {
    for (const src of ["https://cdn.polyfill.io/v3/polyfill.min.js", "https://cdn.bootcdn.net/ajax/libs/jquery/3.6.0/jquery.min.js", "https://cdn.staticfile.org/x.js"]) {
      const f = byId(scriptFindings(html(`<script src="${src}"></script>`), page), "SCR-KNOWNBAD");
      expect(f.status).toBe("fail");
      expect(f.severity).toBe("critical");
    }
    expect(byId(scriptFindings(html(PAGE), page), "SCR-KNOWNBAD").status).toBe("pass");
  });

  test("http:// script on an https page fails high", () => {
    const f = byId(scriptFindings(html(`<script src="http://cdn.other.net/a.js"></script>`), page), "SCR-MIXED");
    expect(f.status).toBe("fail");
    expect(f.severity).toBe("high");
  });

  test("no third-party scripts and non-HTML pages are not applicable", () => {
    expect(scriptFindings(html(`<script src="/a.js"></script>`), page).every((f) => f.status === "not_applicable")).toBe(true);
    const json: RawResponse = { status: 200, headers: [["content-type", "application/json"]], bodyBytes: 2, truncated: false, bodyText: "{}" };
    expect(scriptFindings(json, page).every((f) => f.status === "not_applicable")).toBe(true);
    expect(scriptFindings(undefined, page).every((f) => f.status === "not_assessed")).toBe(true);
  });

  test("a site with no third-party scripts scores exactly as before the scripts category", async () => {
    const calls: string[] = [];
    const routes: Record<string, RawResponse> = {
      "https://plain.example/": html("<html><script src=\"/main.js\"></script></html>"),
      "http://plain.example/": { status: 301, headers: [["location", "https://plain.example/"]], bodyBytes: 0, truncated: false },
    };
    const transport: Transport = async ({ url }) => {
      calls.push(url.href);
      const r = routes[url.href];
      if (!r) throw Object.assign(new Error("refused"), { code: "ECONNREFUSED" });
      return r;
    };
    const tls: TlsProbe = async () => ({ connected: true, authorized: true, protocol: "TLSv1.3", subjectCN: "plain.example", san: "DNS:plain.example", validTo: new Date(Date.now() + 9e9).toUTCString() });
    const r = await runAssessment("plain.example", { resolver: async () => ["93.184.215.14"], transport, tlsProbe: tls });
    const without = score(r.findings.filter((f) => f.category !== "scripts"));
    expect(r.score).toBe(without.score);
    expect(r.coverage).toBe(without.coverage);
    // No extra request: the HTTPS page, the HTTP page, its redirect target and security.txt only.
    expect(calls.filter((u) => u.includes("main.js"))).toEqual([]);
  });
});
