// Runs every check for one target and assembles the report.

import { cookieFindings } from "./cookies";
import { disclosureFindings } from "./disclosure";
import { headerFindings, policyFindings } from "./headers";
import { SafeClient, type ClientOptions } from "./http";
import { score } from "./scoring";
import { scriptFindings } from "./scripts";
import { hostOf, parseTarget, resolveSafe } from "./target";
import { nodeTlsProbe, tlsFindings, type TlsInfo, type TlsProbe } from "./tls";
import { httpsFindings, redirectFindings } from "./transport";
import { SEVERITIES, type Finding, type Report, type Severity } from "./types";

export const SCANNER_VERSION = "1.1.0";

export const LIMITATIONS = [
  "This is a passive, preliminary configuration assessment, not a penetration test or a guarantee of security.",
  "Only the page you entered and its redirects were requested (plus /.well-known/security.txt); other pages and APIs may be configured differently.",
  "Cookies set after login or by JavaScript are not visible to a passive check.",
  "TLS: the negotiated protocol is reported; enabled cipher suites and older protocol versions are not enumerated.",
  "No application-level testing (XSS, SQL injection, authentication, business logic) was performed.",
];

export interface AssessOptions extends ClientOptions {
  tlsProbe?: TlsProbe;
  now?: () => Date;
  id?: string;
}

/** Throws TargetError for invalid or unsafe targets before any request is sent. */
export async function runAssessment(rawTarget: string, opts: AssessOptions = {}): Promise<Report> {
  const now = opts.now ?? (() => new Date());
  const started = now();
  const url = parseTarget(rawTarget);
  const hostname = hostOf(url);
  const client = new SafeClient(opts);
  const ip = await resolveSafe(hostname, client.resolver); // fail fast on unsafe targets
  const path = `${url.pathname}${url.search}` || "/";

  const httpsUrl = new URL(`https://${hostname}${path}`);
  const httpUrl = new URL(`http://${hostname}${path}`);
  const probe = opts.tlsProbe ?? nodeTlsProbe;

  const [httpsChain, httpChain, tlsInfo] = await Promise.all([
    client.chain(httpsUrl, true),
    client.chain(httpUrl),
    probe(hostname, ip, client.timeoutMs).catch(
      (e): TlsInfo => ({ connected: false, authorized: false, error: (e as Error).message }),
    ),
  ]);

  const onHttps = httpsChain.final?.url.protocol === "https:";
  const primary = onHttps ? httpsChain.final : httpChain.final;

  let securityTxt: { status: number; hasContact: boolean; error?: string } | undefined;
  if (onHttps && httpsChain.final) {
    try {
      const r = await client.get(new URL("/.well-known/security.txt", httpsChain.final.url), true);
      securityTxt = {
        status: r.response.status,
        hasContact: r.response.status === 200 && /^\s*contact\s*:/im.test(r.response.bodyText ?? ""),
      };
    } catch (e) {
      securityTxt = { status: 0, hasContact: false, error: (e as Error).message };
    }
  }

  const findings: Finding[] = [
    ...httpsFindings(httpsChain, httpChain, hostname),
    ...tlsFindings(tlsInfo, hostname, now()),
    ...headerFindings(primary?.response, onHttps),
    ...policyFindings(primary?.response, securityTxt),
    ...cookieFindings([...httpsChain.responses, ...httpChain.responses].map((r) => r.response)),
    ...disclosureFindings(primary?.response),
    ...redirectFindings(httpsChain, httpChain, hostname),
    ...scriptFindings(onHttps ? httpsChain.final?.response : undefined, onHttps ? httpsChain.final?.url : undefined),
  ];

  const s = score(findings);
  const counts = Object.fromEntries(SEVERITIES.map((sv) => [sv, 0])) as Record<Severity, number>;
  for (const f of findings) if (f.status === "fail" || f.status === "warning") counts[f.severity]++;

  return {
    id: opts.id ?? crypto.randomUUID(),
    target: url.href,
    hostname,
    startedAt: started.toISOString(),
    finishedAt: now().toISOString(),
    score: s.score,
    grade: s.grade,
    coverage: s.coverage,
    cappedByCritical: s.cappedByCritical,
    categories: s.categories,
    counts,
    findings,
    httpsChain: httpsChain.hops,
    httpChain: httpChain.hops,
    limitations: LIMITATIONS,
    scannerVersion: SCANNER_VERSION,
  };
}

/** Issues (fail or warning), most severe first. */
export function issues(report: Report): Finding[] {
  return report.findings
    .filter((f) => f.status === "fail" || f.status === "warning")
    .sort(
      (a, b) =>
        SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) ||
        (a.status === "fail" ? 0 : 1) - (b.status === "fail" ? 0 : 1),
    );
}
