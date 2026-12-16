// Cookie attribute inspection. Cookie VALUES are discarded at parse time and
// never stored, logged or reported: only names and attributes survive.

import { headerAll, type RawResponse } from "./http";
import { finding, type Finding } from "./types";

export interface CookieMeta {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite?: string;
  /** Lifetime in seconds; undefined for session cookies. */
  lifetime?: number;
  sensitive: boolean;
}

const SENSITIVE = /(sess|sid|auth|token|jwt|login|user|account|csrf|xsrf|remember|identity|access|refresh|connect\.sid|phpsessid|jsessionid|asp\.net)/i;

export function parseSetCookie(raw: string, now = Date.now()): CookieMeta | undefined {
  const parts = raw.split(";");
  const first = parts.shift() ?? "";
  const eq = first.indexOf("=");
  const name = (eq >= 0 ? first.slice(0, eq) : first).trim();
  if (!name) return undefined;
  // value intentionally dropped here
  const meta: CookieMeta = { name: name.slice(0, 80), secure: false, httpOnly: false, sensitive: SENSITIVE.test(name) || name.startsWith("__Host-") || name.startsWith("__Secure-") };
  for (const p of parts) {
    const [k, ...rest] = p.split("=");
    const key = (k ?? "").trim().toLowerCase();
    const val = rest.join("=").trim();
    if (key === "secure") meta.secure = true;
    else if (key === "httponly") meta.httpOnly = true;
    else if (key === "samesite") meta.sameSite = val.toLowerCase();
    else if (key === "max-age") {
      const n = Number(val);
      if (Number.isFinite(n)) meta.lifetime = n;
    } else if (key === "expires" && meta.lifetime === undefined) {
      const t = Date.parse(val);
      if (!Number.isNaN(t)) meta.lifetime = Math.round((t - now) / 1000);
    }
  }
  return meta;
}

const YEAR = 365 * 86400;

export function cookieFindings(responses: RawResponse[]): Finding[] {
  const seen = new Map<string, CookieMeta>();
  for (const r of responses) {
    for (const raw of headerAll(r, "set-cookie")) {
      const m = parseSetCookie(raw);
      if (m && !(m.lifetime !== undefined && m.lifetime <= 0)) seen.set(m.name, m); // deletions ignored
    }
  }
  const cookies = [...seen.values()];
  if (!cookies.length) {
    return [
      finding({
        id: "COOKIE-NONE",
        category: "cookies",
        title: "No cookies set on the assessed pages",
        severity: "info",
        status: "not_applicable",
        description: "The pages ShipSafe requested did not set any cookies, so cookie attributes could not be assessed. Cookies set after login or by JavaScript are not visible to a passive check.",
        evidence: "No Set-Cookie headers in any response.",
        confidence: "medium",
      }),
    ];
  }
  const names = (list: CookieMeta[]) => list.map((c) => c.name).join(", ");
  const out: Finding[] = [];

  const noSecure = cookies.filter((c) => !c.secure);
  out.push(
    noSecure.length
      ? finding({ id: "COOKIE-SECURE", category: "cookies", title: "Cookies without the Secure flag", severity: noSecure.some((c) => c.sensitive) ? "high" : "medium", status: "fail", description: "These cookies can be sent over unencrypted HTTP, where they can be intercepted.", evidence: `Set without Secure: ${names(noSecure)} (values not recorded)`, impact: "An attacker on the network can capture these cookies, including session cookies.", recommendation: "Add the Secure attribute to every cookie.", remediation: "Set-Cookie: name=value; Secure; HttpOnly; SameSite=Lax; Path=/" })
      : finding({ id: "COOKIE-SECURE", category: "cookies", title: "All cookies use the Secure flag", severity: "high", status: "pass", description: "Cookies are only sent over HTTPS.", evidence: `Cookies inspected: ${names(cookies)}` }),
  );

  const noHttpOnly = cookies.filter((c) => !c.httpOnly);
  const sensitiveNoHttpOnly = noHttpOnly.filter((c) => c.sensitive);
  out.push(
    sensitiveNoHttpOnly.length
      ? finding({ id: "COOKIE-HTTPONLY", category: "cookies", title: "Session-like cookies readable by JavaScript", severity: "medium", status: "fail", description: "These cookies look like session or auth cookies but lack HttpOnly, so any injected script can read them.", evidence: `Without HttpOnly: ${names(sensitiveNoHttpOnly)} (classified by name; values not recorded)`, impact: "An XSS bug becomes a session hijack.", recommendation: "Add HttpOnly to session and authentication cookies.", remediation: "Set-Cookie: session=…; HttpOnly; Secure; SameSite=Lax", confidence: "medium" })
      : noHttpOnly.length
        ? finding({ id: "COOKIE-HTTPONLY", category: "cookies", title: "Some cookies are readable by JavaScript", severity: "low", status: "warning", description: "These cookies lack HttpOnly. That is fine for cookies your front-end must read (e.g. preferences), but not for anything sensitive.", evidence: `Without HttpOnly: ${names(noHttpOnly)}`, recommendation: "Add HttpOnly unless client-side code needs the cookie.", remediation: "Set-Cookie: name=value; HttpOnly; Secure", confidence: "medium" })
        : finding({ id: "COOKIE-HTTPONLY", category: "cookies", title: "All cookies use HttpOnly", severity: "medium", status: "pass", description: "Scripts cannot read these cookies.", evidence: `Cookies inspected: ${names(cookies)}` }),
  );

  const noneInsecure = cookies.filter((c) => c.sameSite === "none" && !c.secure);
  const noSameSite = cookies.filter((c) => !c.sameSite);
  const badSameSite = cookies.filter((c) => c.sameSite && !["strict", "lax", "none"].includes(c.sameSite));
  if (noneInsecure.length || badSameSite.length) {
    out.push(finding({ id: "COOKIE-SAMESITE", category: "cookies", title: "Cookies with an invalid SameSite setting", severity: "medium", status: "fail", description: "SameSite=None requires Secure (browsers reject it otherwise), and unknown SameSite values are ignored.", evidence: [noneInsecure.length ? `SameSite=None without Secure: ${names(noneInsecure)}` : "", badSameSite.length ? `Unknown SameSite value: ${names(badSameSite)}` : ""].filter(Boolean).join("; "), impact: "The cookie may be rejected or sent cross-site, exposing it to CSRF.", recommendation: "Use SameSite=Lax (or Strict); use None only with Secure for cookies that must work cross-site.", remediation: "Set-Cookie: name=value; Secure; SameSite=Lax" }));
  } else if (noSameSite.length) {
    out.push(finding({ id: "COOKIE-SAMESITE", category: "cookies", title: "Cookies without an explicit SameSite", severity: "low", status: "warning", description: "Most browsers now default to Lax, but setting SameSite explicitly makes CSRF protection consistent across browsers.", evidence: `No SameSite: ${names(noSameSite)}`, recommendation: "Set SameSite=Lax or Strict explicitly.", remediation: "Set-Cookie: name=value; Secure; HttpOnly; SameSite=Lax" }));
  } else {
    out.push(finding({ id: "COOKIE-SAMESITE", category: "cookies", title: "All cookies set SameSite", severity: "medium", status: "pass", description: "Cross-site sending is controlled explicitly.", evidence: cookies.map((c) => `${c.name}: SameSite=${c.sameSite}`).join("; ") }));
  }

  const longLived = cookies.filter((c) => c.sensitive && c.lifetime !== undefined && c.lifetime > YEAR);
  out.push(
    longLived.length
      ? finding({ id: "COOKIE-LIFETIME", category: "cookies", title: "Long-lived session-like cookies", severity: "low", status: "warning", description: "Session or auth cookies that live longer than a year widen the window for a stolen cookie to be reused.", evidence: longLived.map((c) => `${c.name}: ${Math.round((c.lifetime ?? 0) / 86400)} days`).join("; "), recommendation: "Keep session lifetimes short and rotate on login.", remediation: "Set-Cookie: session=…; Max-Age=86400; Secure; HttpOnly; SameSite=Lax", confidence: "medium" })
      : finding({ id: "COOKIE-LIFETIME", category: "cookies", title: "Cookie lifetimes are reasonable", severity: "low", status: "pass", description: "No session-like cookie lives longer than a year.", evidence: cookies.map((c) => `${c.name}: ${c.lifetime === undefined ? "session" : `${Math.round(c.lifetime / 86400)} days`}`).join("; ") }),
  );
  return out;
}
