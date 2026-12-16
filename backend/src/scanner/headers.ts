// Security header checks (category "headers") and policy header checks
// (category "policies"). Missing and misconfigured are separate outcomes.

import { header, type RawResponse } from "./http";
import { clip, finding, type Finding, type Status } from "./types";

const MISSING = (name: string) => `Header \`${name}\` is not present in the response.`;

export function headerFindings(res: RawResponse | undefined, servedOverHttps: boolean): Finding[] {
  if (!res) {
    return [
      ["HDR-HSTS", "Strict-Transport-Security", "medium"],
      ["HDR-CSP", "Content-Security-Policy", "medium"],
      ["HDR-XCTO", "X-Content-Type-Options", "low"],
      ["HDR-XFO", "Clickjacking protection", "medium"],
    ].map(([id, t, s]) =>
      finding({
        id: id!,
        category: "headers",
        title: `${t} not assessed`,
        severity: s as Finding["severity"],
        status: "not_assessed",
        description: "No response was received from the site, so headers could not be inspected.",
        evidence: "No HTTP response.",
      }),
    );
  }
  return [hsts(res, servedOverHttps), csp(res), xcto(res), xfo(res)];
}

function hsts(res: RawResponse, https: boolean): Finding {
  const base = { id: "HDR-HSTS", category: "headers" as const, severity: "medium" as const };
  const fix = {
    impact: "Without HSTS, a visitor's first plain-HTTP request can be intercepted and downgraded (SSL stripping).",
    recommendation: "Send Strict-Transport-Security with max-age of at least one year.",
    remediation: "Strict-Transport-Security: max-age=31536000; includeSubDomains",
  };
  if (!https) {
    return finding({ ...base, title: "HSTS not applicable without HTTPS", status: "not_applicable", description: "HSTS only takes effect over HTTPS; the site's HTTPS response was not available.", evidence: "Final response was not served over HTTPS." });
  }
  const v = header(res, "strict-transport-security");
  if (!v) return finding({ ...base, ...fix, title: "Strict-Transport-Security is missing", status: "fail", description: "The site does not tell browsers to always use HTTPS.", evidence: MISSING("Strict-Transport-Security") });
  const m = v.match(/max-age\s*=\s*"?(\d+)"?/i);
  if (!m) return finding({ ...base, ...fix, title: "Strict-Transport-Security is misconfigured", status: "fail", description: "The header has no valid max-age directive, so browsers ignore it.", evidence: `Strict-Transport-Security: ${clip(v)}` });
  const age = Number(m[1]);
  if (age === 0) return finding({ ...base, ...fix, title: "Strict-Transport-Security is disabled (max-age=0)", status: "fail", description: "max-age=0 tells browsers to forget the HTTPS requirement.", evidence: `Strict-Transport-Security: ${clip(v)}` });
  if (age < 15552000) return finding({ ...base, ...fix, severity: "low", title: "Strict-Transport-Security max-age is short", status: "warning", description: `max-age is ${age} seconds (${Math.round(age / 86400)} days); at least 180 days is recommended, one year is typical.`, evidence: `Strict-Transport-Security: ${clip(v)}` });
  return finding({ ...base, title: "Strict-Transport-Security is set", status: "pass", description: "Browsers are told to use HTTPS for this site.", evidence: `Strict-Transport-Security: ${clip(v)}` });
}

function directives(policy: string): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const part of policy.split(";")) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    const name = tokens[0]!.toLowerCase();
    if (!map.has(name)) map.set(name, tokens.slice(1).map((t) => t.toLowerCase()));
  }
  return map;
}

function csp(res: RawResponse): Finding {
  const base = { id: "HDR-CSP", category: "headers" as const, severity: "medium" as const };
  const fix = {
    impact: "A strong CSP limits what injected scripts can do and is the main defence-in-depth against XSS.",
    recommendation: "Add a Content-Security-Policy that restricts script sources; avoid 'unsafe-inline' and 'unsafe-eval' for scripts.",
    remediation: "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
  };
  const v = header(res, "content-security-policy");
  const ro = header(res, "content-security-policy-report-only");
  if (!v && ro) return finding({ ...base, ...fix, title: "CSP is report-only", status: "warning", description: "A Content-Security-Policy-Report-Only header exists, which reports violations but blocks nothing.", evidence: `Content-Security-Policy-Report-Only: ${clip(ro)}` });
  if (!v) return finding({ ...base, ...fix, title: "Content-Security-Policy is missing", status: "fail", description: "The site sends no Content-Security-Policy.", evidence: MISSING("Content-Security-Policy") });
  const d = directives(v);
  const script = d.get("script-src") ?? d.get("default-src");
  const problems: string[] = [];
  if (!script) problems.push("no script-src or default-src, so scripts are unrestricted");
  else {
    const hasNonceOrHash = script.some((t) => /^'(nonce-|sha256-|sha384-|sha512-)/.test(t) || t === "'strict-dynamic'");
    if (script.includes("'unsafe-inline'") && !hasNonceOrHash) problems.push("'unsafe-inline' allows inline scripts");
    if (script.includes("'unsafe-eval'")) problems.push("'unsafe-eval' allows eval()");
    if (script.some((t) => t === "*" || t === "http:" || t === "https:" || t === "data:")) problems.push("a wildcard or scheme-only source allows scripts from anywhere");
  }
  if (problems.length) {
    return finding({ ...base, ...fix, title: "Content-Security-Policy is weak", status: "warning", description: `The policy is present but ${problems.join("; ")}.`, evidence: `Content-Security-Policy: ${clip(v, 500)}`, confidence: "medium" });
  }
  return finding({ ...base, title: "Content-Security-Policy restricts scripts", status: "pass", description: "A CSP is present and restricts script sources.", evidence: `Content-Security-Policy: ${clip(v, 500)}` });
}

function xcto(res: RawResponse): Finding {
  const base = { id: "HDR-XCTO", category: "headers" as const, severity: "low" as const };
  const fix = {
    impact: "Browsers may MIME-sniff responses and execute content as a different type than intended.",
    recommendation: "Send X-Content-Type-Options: nosniff on every response.",
    remediation: "X-Content-Type-Options: nosniff",
  };
  const v = header(res, "x-content-type-options");
  if (!v) return finding({ ...base, ...fix, title: "X-Content-Type-Options is missing", status: "fail", description: "MIME-type sniffing is not disabled.", evidence: MISSING("X-Content-Type-Options") });
  if (v.trim().toLowerCase() !== "nosniff") return finding({ ...base, ...fix, title: "X-Content-Type-Options is misconfigured", status: "fail", description: "The only valid value is `nosniff`; browsers ignore anything else.", evidence: `X-Content-Type-Options: ${clip(v)}` });
  return finding({ ...base, title: "X-Content-Type-Options is set", status: "pass", description: "MIME-type sniffing is disabled.", evidence: `X-Content-Type-Options: ${clip(v)}` });
}

function xfo(res: RawResponse): Finding {
  const base = { id: "HDR-XFO", category: "headers" as const, severity: "medium" as const };
  const fix = {
    impact: "Another site can frame your pages and trick users into clicking (clickjacking).",
    recommendation: "Use CSP frame-ancestors (modern) and/or X-Frame-Options: DENY or SAMEORIGIN.",
    remediation: "X-Frame-Options: DENY\nContent-Security-Policy: frame-ancestors 'none'",
  };
  const cspV = header(res, "content-security-policy");
  const fa = cspV ? directives(cspV).get("frame-ancestors") : undefined;
  const v = header(res, "x-frame-options");
  if (fa && fa.length) {
    const open = fa.includes("*") || fa.includes("https:") || fa.includes("http:");
    if (open) return finding({ ...base, ...fix, title: "frame-ancestors allows any site", status: "fail", description: "CSP frame-ancestors is set to a wildcard, which permits framing by anyone.", evidence: `frame-ancestors ${fa.join(" ")}` });
    return finding({ ...base, title: "Clickjacking protection via CSP frame-ancestors", status: "pass", description: "CSP frame-ancestors restricts who may frame the site.", evidence: `frame-ancestors ${fa.join(" ")}${v ? `; X-Frame-Options: ${clip(v)}` : ""}` });
  }
  if (!v) return finding({ ...base, ...fix, title: "Clickjacking protection is missing", status: "fail", description: "Neither X-Frame-Options nor CSP frame-ancestors is set.", evidence: `${MISSING("X-Frame-Options")} No frame-ancestors directive in CSP.` });
  const val = v.trim().toUpperCase();
  if (val === "DENY" || val === "SAMEORIGIN") return finding({ ...base, title: "X-Frame-Options is set", status: "pass", description: "Framing by other sites is blocked.", evidence: `X-Frame-Options: ${clip(v)}` });
  if (val.startsWith("ALLOW-FROM")) return finding({ ...base, ...fix, title: "X-Frame-Options uses obsolete ALLOW-FROM", status: "fail", description: "Modern browsers ignore ALLOW-FROM, so framing is effectively unrestricted.", evidence: `X-Frame-Options: ${clip(v)}` });
  return finding({ ...base, ...fix, title: "X-Frame-Options is misconfigured", status: "fail", description: "Valid values are DENY or SAMEORIGIN; browsers ignore this value.", evidence: `X-Frame-Options: ${clip(v)}` });
}

// ---------- policies ----------

export function policyFindings(res: RawResponse | undefined, securityTxt?: { status: number; hasContact: boolean; error?: string }): Finding[] {
  if (!res) {
    return ["POL-REFERRER", "POL-PERMISSIONS", "POL-COOP", "POL-CORP"].map((id) =>
      finding({ id, category: "policies", title: "Policy header not assessed", severity: "low", status: "not_assessed", description: "No response was received.", evidence: "No HTTP response." }),
    );
  }
  const out: Finding[] = [];

  const ref = header(res, "referrer-policy");
  const refFix = {
    impact: "Full URLs (which can include tokens or private paths) may leak to other sites in the Referer header.",
    recommendation: "Set Referrer-Policy: strict-origin-when-cross-origin (or stricter).",
    remediation: "Referrer-Policy: strict-origin-when-cross-origin",
  };
  if (!ref) out.push(finding({ id: "POL-REFERRER", category: "policies", severity: "low", status: "warning", title: "Referrer-Policy is missing", description: "Modern browsers default to strict-origin-when-cross-origin, but setting it explicitly protects older browsers and documents intent.", evidence: MISSING("Referrer-Policy"), ...refFix }));
  else {
    const last = ref.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean).pop() ?? "";
    const valid = ["no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url"];
    if (!valid.includes(last)) out.push(finding({ id: "POL-REFERRER", category: "policies", severity: "low", status: "fail", title: "Referrer-Policy has an invalid value", description: "Browsers ignore unknown values.", evidence: `Referrer-Policy: ${clip(ref)}`, ...refFix }));
    else if (last === "unsafe-url" || last === "no-referrer-when-downgrade") out.push(finding({ id: "POL-REFERRER", category: "policies", severity: "low", status: "fail", title: "Referrer-Policy leaks full URLs", description: `\`${last}\` sends the full URL, including path and query, to other sites.`, evidence: `Referrer-Policy: ${clip(ref)}`, ...refFix }));
    else out.push(finding({ id: "POL-REFERRER", category: "policies", severity: "low", status: "pass", title: "Referrer-Policy is set", description: "Cross-site referrer data is limited.", evidence: `Referrer-Policy: ${clip(ref)}` }));
  }

  const pp = header(res, "permissions-policy");
  out.push(
    pp
      ? finding({ id: "POL-PERMISSIONS", category: "policies", severity: "low", status: "pass", title: "Permissions-Policy is set", description: "Browser features (camera, microphone, geolocation…) are explicitly controlled.", evidence: `Permissions-Policy: ${clip(pp)}` })
      : finding({ id: "POL-PERMISSIONS", category: "policies", severity: "low", status: "warning", title: "Permissions-Policy is missing", description: "The site does not restrict powerful browser features for itself or embedded frames.", evidence: MISSING("Permissions-Policy"), impact: "Embedded third-party content may request camera, microphone or location access.", recommendation: "Disable features you do not use.", remediation: "Permissions-Policy: camera=(), microphone=(), geolocation=(), browsing-topics=()" }),
  );

  out.push(enumHeader(res, "POL-COOP", "Cross-Origin-Opener-Policy", ["same-origin", "same-origin-allow-popups", "unsafe-none", "noopener-allow-popups"], "same-origin", "Other windows you open (or that open you) can keep a handle to your page, enabling cross-window attacks such as XS-Leaks."));
  out.push(enumHeader(res, "POL-CORP", "Cross-Origin-Resource-Policy", ["same-origin", "same-site", "cross-origin"], "same-origin", "Other sites can embed your resources, which helps side-channel attacks like Spectre."));

  if (securityTxt) {
    out.push(
      securityTxt.status === 200 && securityTxt.hasContact
        ? finding({ id: "POL-SECURITYTXT", category: "policies", severity: "info", status: "pass", title: "security.txt is published", description: "Researchers have a documented way to report vulnerabilities.", evidence: "/.well-known/security.txt returned 200 with a Contact: field." })
        : finding({ id: "POL-SECURITYTXT", category: "policies", severity: "info", status: "warning", title: "No security.txt", description: "There is no /.well-known/security.txt telling researchers how to report vulnerabilities (RFC 9116).", evidence: securityTxt.error ? `Request failed: ${clip(securityTxt.error)}` : `/.well-known/security.txt returned ${securityTxt.status}${securityTxt.status === 200 ? " without a Contact: field" : ""}.`, recommendation: "Publish a security.txt with a Contact and Expires field.", remediation: "Contact: mailto:security@yourdomain.com\nExpires: 2027-12-31T23:59:59Z" }),
    );
  }
  return out;
}

function enumHeader(res: RawResponse, id: string, name: string, valid: string[], recommended: string, impact: string): Finding {
  const v = header(res, name);
  const fix = { impact, recommendation: `Send ${name}: ${recommended} unless the page must interact cross-origin.`, remediation: `${name}: ${recommended}` };
  if (!v) return finding({ id, category: "policies", severity: "low", status: "warning", title: `${name} is missing`, description: `${name} is not set, so the browser default (least isolated) applies.`, evidence: MISSING(name), ...fix });
  const val = v.split(";")[0]!.trim().toLowerCase();
  let status: Status = "pass";
  let desc = `${name} is set.`;
  if (!valid.includes(val)) {
    status = "fail";
    desc = `\`${val}\` is not a valid value; browsers ignore it.`;
  } else if (val === "unsafe-none" || val === "cross-origin") {
    status = "warning";
    desc = `\`${val}\` explicitly opts out of isolation.`;
  }
  return finding({ id, category: "policies", severity: "low", status, title: status === "pass" ? `${name} is set` : status === "fail" ? `${name} is misconfigured` : `${name} allows cross-origin access`, description: desc, evidence: `${name}: ${clip(v)}`, ...(status === "pass" ? {} : fix) });
}
