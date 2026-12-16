// Information disclosure via response headers. Naming a technology is normal and
// low risk; exact version numbers are what help an attacker match known CVEs.

import { header, type RawResponse } from "./http";
import { clip, finding, type Finding } from "./types";

const VERSION = /\d+\.\d+/;

export function disclosureFindings(res: RawResponse | undefined): Finding[] {
  if (!res) {
    return [finding({ id: "DISC-SERVER", category: "disclosure", title: "Disclosure not assessed", severity: "low", status: "not_assessed", description: "No response was received.", evidence: "No HTTP response." })];
  }
  const out: Finding[] = [];
  const server = header(res, "server");
  if (!server) {
    out.push(finding({ id: "DISC-SERVER", category: "disclosure", title: "Server header not disclosed", severity: "low", status: "pass", description: "No Server header is sent.", evidence: "No `Server` header." }));
  } else if (VERSION.test(server)) {
    out.push(finding({ id: "DISC-SERVER", category: "disclosure", title: "Server header reveals a version number", severity: "low", status: "warning", description: "The exact server software version is advertised, which lets attackers look up known vulnerabilities for that version.", evidence: `Server: ${clip(server)}`, impact: "Makes targeted exploitation of unpatched versions easier. It is not a vulnerability by itself.", recommendation: "Hide the version number.", remediation: "Nginx: `server_tokens off;`  Apache: `ServerTokens Prod`" }));
  } else {
    out.push(finding({ id: "DISC-SERVER", category: "disclosure", title: "Server header names the platform only", severity: "low", status: "pass", description: "The Server header names the platform without a version, which is normal (CDNs and hosts set this).", evidence: `Server: ${clip(server)}` }));
  }

  const powered = header(res, "x-powered-by");
  out.push(
    powered
      ? finding({ id: "DISC-POWEREDBY", category: "disclosure", title: "X-Powered-By header is present", severity: "low", status: VERSION.test(powered) ? "fail" : "warning", description: "This header advertises the framework or runtime and serves no purpose for visitors.", evidence: `X-Powered-By: ${clip(powered)}`, impact: "Helps attackers fingerprint the stack.", recommendation: "Remove X-Powered-By.", remediation: "Express: `app.disable('x-powered-by')`  Next.js: `poweredByHeader: false` in next.config.js" })
      : finding({ id: "DISC-POWEREDBY", category: "disclosure", title: "No X-Powered-By header", severity: "low", status: "pass", description: "The framework is not advertised.", evidence: "No `X-Powered-By` header." }),
  );

  const extra = ["x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-drupal-cache", "x-php-version", "x-runtime-version"]
    .map((h) => [h, header(res, h)] as const)
    .filter(([, v]) => v);
  out.push(
    extra.length
      ? finding({ id: "DISC-EXTRA", category: "disclosure", title: "Extra technology headers disclosed", severity: "low", status: "warning", description: "Additional headers reveal platform or version details.", evidence: extra.map(([h, v]) => `${h}: ${clip(v!)}`).join("; "), recommendation: "Remove headers that are not needed by clients.", remediation: "Strip them at the web server or framework (e.g. Nginx `proxy_hide_header X-Generator;`)." })
      : finding({ id: "DISC-EXTRA", category: "disclosure", title: "No extra technology headers", severity: "low", status: "pass", description: "No version-revealing platform headers were found.", evidence: "Checked X-AspNet-Version, X-AspNetMvc-Version, X-Generator, X-Drupal-Cache, X-PHP-Version, X-Runtime-Version." }),
  );
  return out;
}
