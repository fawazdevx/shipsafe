// HTTPS availability, HTTP->HTTPS redirect, downgrade and redirect-chain checks.

import type { ChainResult } from "./http";
import { clip, finding, type Finding, type RedirectHop } from "./types";

const chainText = (hops: RedirectHop[]) =>
  hops.map((h) => `${h.url} → ${h.status ?? h.error ?? "?"}`).join("  ⇒  ");

const bareHost = (h: string) => h.toLowerCase().replace(/^www\./, "");

export function httpsFindings(https: ChainResult, http: ChainResult, hostname: string): Finding[] {
  const out: Finding[] = [];

  // HTTPS-001 availability
  if (https.final && https.final.url.protocol === "https:") {
    const st = https.final.response.status;
    out.push(
      st >= 500
        ? finding({ id: "HTTPS-001", category: "https", title: "HTTPS responds with a server error", severity: "critical", status: "warning", description: `The site is reachable over HTTPS but returned HTTP ${st}.`, evidence: chainText(https.hops), impact: "Visitors get an error page.", recommendation: "Check the application or upstream behind HTTPS.", confidence: "medium" })
        : finding({ id: "HTTPS-001", category: "https", title: "HTTPS is available", severity: "critical", status: "pass", description: "The site answered over HTTPS.", evidence: chainText(https.hops) }),
    );
  } else if (https.blockedHop) {
    out.push(finding({ id: "HTTPS-001", category: "https", title: "HTTPS not assessed", severity: "critical", status: "not_assessed", description: "The HTTPS redirect chain led to an address ShipSafe will not contact.", evidence: chainText(https.hops) }));
  } else {
    out.push(finding({ id: "HTTPS-001", category: "https", title: "HTTPS is not available", severity: "critical", status: "fail", description: "ShipSafe could not load the site over HTTPS.", evidence: `${chainText(https.hops)}${https.error ? ` — ${clip(https.error)}` : ""}`, impact: "Everything visitors send, including passwords and cookies, travels unencrypted.", recommendation: "Enable HTTPS with a trusted certificate.", remediation: "Most hosts (Vercel, Netlify, Cloudflare) enable HTTPS automatically; on your own server use certbot with Nginx." }));
  }

  // HTTPS-002 HTTP -> HTTPS redirect
  const first = http.hops[0];
  const reachedHttps = http.hops.some((h) => h.url.startsWith("https://"));
  if (first?.error && !first.status) {
    if (http.errorCode === "blocked_address" || http.errorCode === "blocked_port") {
      out.push(finding({ id: "HTTPS-002", category: "https", title: "HTTP redirect not assessed", severity: "high", status: "not_assessed", description: "The plain-HTTP request was not made.", evidence: clip(first.error) }));
    } else {
      out.push(finding({ id: "HTTPS-002", category: "https", title: "Plain HTTP (port 80) is not reachable", severity: "low", status: "warning", description: "Nothing answers on port 80. That is safe, but visitors who type http:// get a connection error instead of being redirected to HTTPS.", evidence: `http://${hostname}/ — ${clip(first.error)}`, recommendation: "Optionally serve a permanent redirect on port 80 to HTTPS.", remediation: "Nginx: `server { listen 80; return 301 https://$host$request_uri; }`", confidence: "medium" }));
    }
  } else if (first?.status && first.status >= 300 && first.status < 400 && reachedHttps) {
    const perm = first.status === 301 || first.status === 308;
    out.push(finding({ id: "HTTPS-002", category: "https", title: perm ? "HTTP redirects to HTTPS" : "HTTP redirects to HTTPS with a temporary redirect", severity: "high", status: perm ? "pass" : "warning", description: perm ? "Plain-HTTP visitors are permanently redirected to HTTPS." : `The redirect uses ${first.status} (temporary). A permanent 301/308 lets browsers and search engines remember it.`, evidence: chainText(http.hops), recommendation: perm ? "" : "Use a 301 or 308 redirect.", remediation: perm ? "" : "Nginx: `return 301 https://$host$request_uri;`" }));
  } else {
    out.push(finding({ id: "HTTPS-002", category: "https", title: "HTTP does not redirect to HTTPS", severity: "high", status: "fail", description: "The site serves content over plain HTTP instead of redirecting to HTTPS.", evidence: chainText(http.hops), impact: "Visitors who type the address or follow an old http:// link use an unencrypted, tamperable connection.", recommendation: "Redirect all HTTP traffic to HTTPS with a 301 and add HSTS.", remediation: "Nginx: `server { listen 80; return 301 https://$host$request_uri; }`  Vercel/Netlify do this automatically for custom domains once HTTPS is active." }));
  }

  // HTTPS-003 downgrade to HTTP inside a chain that already reached HTTPS
  const downgrade = [https, http].flatMap((c) => {
    let sawHttps = false;
    const bad: string[] = [];
    for (const h of c.hops) {
      if (h.url.startsWith("https://")) sawHttps = true;
      else if (sawHttps) bad.push(h.url);
    }
    return bad;
  });
  out.push(
    downgrade.length
      ? finding({ id: "HTTPS-003", category: "https", title: "Redirect downgrades HTTPS to HTTP", severity: "high", status: "fail", description: "A redirect sends visitors from HTTPS back to plain HTTP.", evidence: `Insecure destination(s): ${downgrade.map((u) => clip(u, 120)).join(", ")}`, impact: "The encrypted connection is thrown away mid-navigation; cookies without Secure leak.", recommendation: "Make every redirect target an https:// URL.", remediation: "Check absolute redirects in app code and proxy `Location` rewriting (Nginx `proxy_redirect`)." })
      : finding({ id: "HTTPS-003", category: "https", title: "No HTTPS-to-HTTP downgrades", severity: "high", status: "pass", description: "No redirect sends visitors from HTTPS back to HTTP.", evidence: chainText(https.hops) }),
  );
  return out;
}

export function redirectFindings(https: ChainResult, http: ChainResult, hostname: string): Finding[] {
  const out: Finding[] = [];
  const redirects = Math.max(0, https.hops.length - 1);
  out.push(
    redirects > 3
      ? finding({ id: "RED-001", category: "redirects", title: "Long redirect chain", severity: "low", status: "warning", description: `Loading the site over HTTPS takes ${redirects} redirects.`, evidence: chainText(https.hops), impact: "Each hop adds latency and another place for misconfiguration.", recommendation: "Redirect straight to the final URL in one hop." })
      : finding({ id: "RED-001", category: "redirects", title: "Short redirect chain", severity: "low", status: "pass", description: `${redirects} redirect(s) over HTTPS.`, evidence: chainText(https.hops) }),
  );

  const looping = [https, http].find((c) => c.loop || c.tooManyRedirects);
  out.push(
    looping
      ? finding({ id: "RED-002", category: "redirects", title: looping.loop ? "Redirect loop" : "Too many redirects", severity: "medium", status: "fail", description: looping.loop ? "The redirects return to a URL already visited, so browsers show an error." : "The chain is longer than browsers or ShipSafe will follow.", evidence: `${chainText(looping.hops)} — ${looping.error}`, impact: "Visitors cannot load the page.", recommendation: "Fix conflicting redirect rules (often app vs CDN/proxy both forcing HTTPS or www)." })
      : finding({ id: "RED-002", category: "redirects", title: "No redirect loops", severity: "medium", status: "pass", description: "Redirect chains terminate normally.", evidence: `HTTPS: ${https.hops.length} hop(s); HTTP: ${http.hops.length} hop(s)` }),
  );

  const blocked = [https, http].map((c) => c.blockedHop).filter(Boolean) as string[];
  out.push(
    blocked.length
      ? finding({ id: "RED-003", category: "redirects", title: "Redirect points to a private or blocked destination", severity: "high", status: "fail", description: "A redirect from your public site points to a private, internal or non-standard address. ShipSafe stopped and did not follow it.", evidence: `Blocked destination(s): ${blocked.map((u) => clip(u, 120)).join(", ")}`, impact: "This can leak internal hostnames or indicate an open-redirect or proxy misconfiguration.", recommendation: "Make redirects point only to public HTTPS URLs on standard ports.", confidence: "medium" })
      : finding({ id: "RED-003", category: "redirects", title: "Redirect destinations are public", severity: "high", status: "pass", description: "Every redirect destination was a public address on a standard port.", evidence: `${https.hops.length + http.hops.length} hop(s) validated` }),
  );

  const finalHost = https.final ? https.final.url.hostname : undefined;
  if (finalHost && bareHost(finalHost) !== bareHost(hostname)) {
    out.push(finding({ id: "RED-004", category: "redirects", title: "Redirects to a different domain", severity: "info", status: "warning", description: `${hostname} ends up on ${finalHost}. That can be intended (a marketing domain, an app host), but the headers in this report belong to ${finalHost}.`, evidence: chainText(https.hops), confidence: "medium" }));
  } else {
    out.push(finding({ id: "RED-004", category: "redirects", title: "Stays on the same site", severity: "info", status: "pass", description: "The site does not redirect to another domain.", evidence: finalHost ? `Final host: ${finalHost}` : "No final HTTPS host." }));
  }
  return out;
}
