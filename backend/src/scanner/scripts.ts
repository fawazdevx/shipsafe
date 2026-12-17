// Third-party script audit. Reads the HTML the scanner already downloaded for the final HTTPS page;
// it never fetches the scripts themselves, so it adds no request.

import { header, type RawResponse } from "./http";
import { clip, finding, type Finding } from "./types";

/**
 * Domains tied to the 2024 polyfill.io supply-chain attack (one operator, shared Cloudflare account).
 * Sources: Sansec research (sansec.io/research/polyfill-supply-chain-attack), BleepingComputer 2024-07.
 */
export const COMPROMISED_SCRIPT_DOMAINS = ["polyfill.io", "bootcdn.net", "bootcss.com", "staticfile.net", "staticfile.org"];

export interface ScriptRef {
  src: string;
  host: string;
  integrity: boolean;
  insecure: boolean;
}

/** Two-part public suffixes common enough to matter; anything else uses the last two labels. */
const TWO_PART_SUFFIXES = new Set(["co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.br", "com.ng", "org.ng", "gov.ng", "edu.ng", "co.za", "com.cn", "com.mx", "co.in", "co.kr", "com.tr"]);

/** Approximate registrable domain ("www.shop.example.co.uk" -> "example.co.uk"). */
export function siteOf(host: string): string {
  const labels = host.toLowerCase().replace(/\.$/, "").split(".");
  if (labels.length <= 2) return labels.join(".");
  const lastTwo = labels.slice(-2).join(".");
  return TWO_PART_SUFFIXES.has(lastTwo) ? labels.slice(-3).join(".") : lastTwo;
}

function attr(tag: string, name: string): string | undefined {
  const m = new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i").exec(tag);
  return m ? (m[1] ?? m[2] ?? m[3] ?? "").trim() : new RegExp(`\\s${name}(?=[\\s>/])`, "i").test(tag) ? "" : undefined;
}

/** Third-party `<script src>` references on the page, in order, without duplicates. */
export function thirdPartyScripts(html: string, pageUrl: URL): ScriptRef[] {
  const page = siteOf(pageUrl.hostname);
  const noComments = html.replace(/<!--[\s\S]*?-->/g, "");
  const out: ScriptRef[] = [];
  const seen = new Set<string>();
  for (const m of noComments.matchAll(/<script\b[^>]*>/gi)) {
    const src = attr(m[0], "src");
    if (!src) continue;
    let u: URL;
    try {
      u = new URL(src, pageUrl);
    } catch {
      continue;
    }
    if (u.protocol !== "http:" && u.protocol !== "https:") continue;
    if (siteOf(u.hostname) === page || seen.has(u.href)) continue;
    seen.add(u.href);
    const integrity = attr(m[0], "integrity");
    out.push({ src: u.href, host: u.hostname.toLowerCase(), integrity: !!integrity, insecure: u.protocol === "http:" });
  }
  return out;
}

export function isCompromised(host: string): boolean {
  return COMPROMISED_SCRIPT_DOMAINS.some((d) => host === d || host.endsWith(`.${d}`));
}

const list = (xs: ScriptRef[]) => xs.slice(0, 8).map((s) => clip(s.src, 120)).join("\n") + (xs.length > 8 ? `\n…and ${xs.length - 8} more` : "");

export function scriptFindings(res: RawResponse | undefined, pageUrl: URL | undefined): Finding[] {
  const ids = [
    { id: "SCR-SRI", title: "Third-party scripts", severity: "medium" as const },
    { id: "SCR-KNOWNBAD", title: "Scripts from compromised CDNs", severity: "critical" as const },
    { id: "SCR-MIXED", title: "Scripts over plain HTTP", severity: "high" as const },
  ];
  const html = res?.bodyText;
  if (!res || !pageUrl || html === undefined) {
    const why = "The HTTPS page could not be loaded, so its scripts could not be read.";
    return ids.map((x) => finding({ id: x.id, category: "scripts", title: `${x.title}: not assessed`, severity: x.severity, status: "not_assessed", description: why, evidence: why }));
  }
  const type = header(res, "content-type");
  const isHtml = type ? /html/i.test(type) : /<(html|script|head|body)\b/i.test(html);
  if (!isHtml) {
    const why = `The page is not HTML (${clip(type ?? "no content type", 60)}), so it loads no scripts.`;
    return ids.map((x) => finding({ id: x.id, category: "scripts", title: "Not an HTML page", severity: x.severity, status: "not_applicable", description: why, evidence: why }));
  }
  const scripts = thirdPartyScripts(html, pageUrl);
  const note = res.truncated ? " (page was larger than the size cap; only the first part was read)" : "";
  if (!scripts.length) {
    return ids.map((x) =>
      finding({ id: x.id, category: "scripts", title: "No third-party scripts", severity: x.severity, status: "not_applicable", description: `The page loads no scripts from other domains${note}.`, evidence: "No <script src> pointing to another domain." }),
    );
  }

  const noSri = scripts.filter((s) => !s.integrity);
  const bad = scripts.filter((s) => isCompromised(s.host));
  const insecure = scripts.filter((s) => s.insecure);
  const hosts = [...new Set(scripts.map((s) => s.host))];

  return [
    noSri.length
      ? finding({
          id: "SCR-SRI", category: "scripts", severity: "medium", status: "warning",
          title: `${noSri.length} of ${scripts.length} third-party scripts load without integrity checks`,
          description: `The page runs code from ${hosts.length} other domain(s) (${clip(hosts.join(", "), 200)}). Without Subresource Integrity, whoever controls those files controls your page${note}.`,
          evidence: list(noSri),
          impact: "If a script host is compromised or sold, its new owner can inject code into every visitor's session (this is how the 2024 polyfill.io attack spread to 100,000+ sites).",
          recommendation: "Self-host third-party scripts where you can; for fixed versions on a CDN, add integrity and crossorigin attributes.",
          remediation: '<script src="https://cdn.example.com/lib@1.2.3/lib.min.js"\n        integrity="sha384-…" crossorigin="anonymous"></script>',
        })
      : finding({ id: "SCR-SRI", category: "scripts", severity: "medium", status: "pass", title: "Every third-party script has an integrity check", description: `All ${scripts.length} third-party script(s) carry a Subresource Integrity hash.`, evidence: list(scripts) }),
    bad.length
      ? finding({
          id: "SCR-KNOWNBAD", category: "scripts", severity: "critical", status: "fail",
          title: "Scripts load from a CDN tied to the polyfill.io attack",
          description: "These domains were run by the operator behind the 2024 polyfill.io supply-chain attack, which served malicious redirects to visitors.",
          evidence: list(bad),
          impact: "Visitors may be redirected to scam or malware sites, and the operator can run any code on your pages.",
          recommendation: "Remove these scripts now. Self-host the library, or use a trusted mirror such as cdnjs.cloudflare.com with an integrity hash.",
          remediation: "<!-- replace -->\n<script src=\"https://cdnjs.cloudflare.com/polyfill/v3/polyfill.min.js\"></script>",
        })
      : finding({ id: "SCR-KNOWNBAD", category: "scripts", severity: "critical", status: "pass", title: "No scripts from known-compromised CDNs", description: "None of the script hosts are on ShipSafe's list of CDNs tied to the polyfill.io attack.", evidence: `Script hosts: ${clip(hosts.join(", "), 300)}` }),
    insecure.length
      ? finding({
          id: "SCR-MIXED", category: "scripts", severity: "high", status: "fail",
          title: "Scripts load over plain HTTP",
          description: "The HTTPS page references scripts by http:// URLs. Browsers block them, and anyone on the network could replace them where they are not blocked.",
          evidence: list(insecure),
          impact: "Broken features for visitors, or code injection on networks that allow it.",
          recommendation: "Load every script over https://.",
          remediation: 'Change src="http://…" to src="https://…"',
        })
      : finding({ id: "SCR-MIXED", category: "scripts", severity: "high", status: "pass", title: "Every third-party script loads over HTTPS", description: "No script is referenced by an http:// URL.", evidence: `${scripts.length} third-party script(s), all https://` }),
  ];
}
