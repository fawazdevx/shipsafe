import Link from "next/link";
import {
  Bot,
  Cookie,
  EyeOff,
  FileWarning,
  KeyRound,
  Lock,
  MessageSquare,
  Repeat,
  ScanSearch,
  ShieldCheck,
  Sparkles,
  Wrench,
} from "lucide-react";
import ScanForm from "@/components/ScanForm";
import { ScoreRing, SeverityBadge } from "@/components/ui";
import type { Severity } from "@/lib/api";

// A real ShipSafe scan of example.com (run 2026-12-15), shown as a preview.
const PREVIEW = {
  host: "example.com",
  score: 60,
  grade: "D",
  issues: [
    ["high", "HTTP does not redirect to HTTPS", "http://example.com/ → 200"],
    ["medium", "Strict-Transport-Security is missing", "Header not present in the response"],
    ["medium", "Content-Security-Policy is missing", "Header not present in the response"],
    ["medium", "Clickjacking protection is missing", "No X-Frame-Options or frame-ancestors"],
    ["low", "X-Content-Type-Options is missing", "Header not present in the response"],
  ] as [Severity, string, string][],
};

const CHECKS = [
  { icon: Lock, title: "HTTPS", body: "HTTPS availability, HTTP→HTTPS redirects, and redirects that downgrade back to HTTP." },
  { icon: KeyRound, title: "TLS certificate", body: "Trusted chain, expiry date, hostname match, issuer and negotiated TLS version." },
  { icon: ShieldCheck, title: "Security headers", body: "HSTS, Content-Security-Policy, X-Content-Type-Options and clickjacking protection. Missing and misconfigured are reported separately." },
  { icon: FileWarning, title: "Security policies", body: "Referrer-Policy, Permissions-Policy, COOP, CORP and security.txt." },
  { icon: Cookie, title: "Cookies", body: "Secure, HttpOnly, SameSite and lifetime. Cookie values are never stored." },
  { icon: EyeOff, title: "Information disclosure", body: "Server and X-Powered-By version leaks. Naming a platform is normal; exact versions help attackers." },
  { icon: Repeat, title: "Redirects", body: "Chain length, loops, cross-domain hops, and redirects to private addresses." },
];

const FAQ: [string, string][] = [
  ["Is this a penetration test?", "No. ShipSafe performs a passive, preliminary configuration assessment: it makes a few ordinary GET requests and a TLS handshake, then inspects what your site returns. It does not try to exploit anything, guess passwords or inject payloads."],
  ["Which sites can I scan?", "Public websites you own or are authorized to assess, on standard ports 80 and 443. ShipSafe refuses private, internal and cloud-metadata addresses, and re-checks every redirect."],
  ["Does the AI decide my score?", "No. Every pass or fail comes from deterministic checks with the evidence attached. The open model running on Nebius only explains, prioritizes and writes fixes for findings the scanner actually produced."],
  ["What happens if the AI is unavailable?", "The report still works. You get ShipSafe's built-in guidance and stack snippets, clearly labelled, instead of AI explanations."],
  ["How is the score calculated?", "Seven weighted categories (HTTPS 15, TLS 20, headers 25, cookies 15, disclosure 10, policies 10, redirects 5). Checks are worth points by severity; passes earn full points, warnings half. Any failed critical check caps the score at 40, and anything not assessed lowers coverage instead of counting as a pass."],
  ["Do you store my site's data?", "Reports keep the headers and certificate details needed as evidence. Cookie values and page content are never stored."],
];

export default function Home() {
  return (
    <>
      {/* Hero */}
      <section id="scan" className="bg-grid">
        <div className="mx-auto grid max-w-6xl gap-12 px-4 pb-20 pt-16 sm:px-6 lg:grid-cols-[1.1fr_1fr] lg:items-center lg:pt-24">
          <div>
            <p className="mb-4 inline-flex items-center gap-2 rounded-full border border-line-2 bg-panel/70 px-3 py-1 text-xs text-muted">
              <Sparkles className="h-3.5 w-3.5 text-cyan" aria-hidden /> Don&apos;t just ship fast. Ship securely.
            </p>
            <h1 className="text-4xl font-semibold leading-[1.1] tracking-tight sm:text-5xl">
              Your website is live.
              <br />
              <span className="bg-gradient-to-r from-violet-2 to-cyan bg-clip-text text-transparent">But is it secure?</span>
            </h1>
            <p className="mt-5 max-w-xl text-lg text-muted">
              Scan your website, uncover security weaknesses, and get practical fixes with ShipSafe&apos;s AI security agent.
            </p>
            <div className="mt-8 max-w-xl">
              <ScanForm />
            </div>
            <Link href="#agent" className="inline-flex items-center gap-2 text-sm font-medium text-violet-2 hover:text-white">
              <Bot className="h-4 w-4" aria-hidden /> Meet the AI Agent →
            </Link>
          </div>

          {/* Report preview */}
          <div className="rounded-2xl border border-line-2 bg-panel/90 p-5 shadow-2xl shadow-black/40">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-xs uppercase tracking-wider text-dim">Example report</p>
                <p className="font-medium">{PREVIEW.host}</p>
              </div>
              <ScoreRing score={PREVIEW.score} grade={PREVIEW.grade} size={92} />
            </div>
            <ul className="mt-4 divide-y divide-line">
              {PREVIEW.issues.map(([sev, title, ev]) => (
                <li key={title} className="flex items-start gap-3 py-2.5">
                  <SeverityBadge severity={sev} />
                  <div className="min-w-0">
                    <p className="text-sm">{title}</p>
                    <p className="truncate font-mono text-xs text-dim">{ev}</p>
                  </div>
                </li>
              ))}
            </ul>
            <p className="mt-3 text-xs text-dim">A real ShipSafe scan of example.com, run 15 Dec 2026.</p>
          </div>
        </div>
      </section>

      {/* How it works */}
      <section className="border-t border-line/70">
        <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6">
          <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">How it works</h2>
          <ol className="mt-10 grid gap-6 md:grid-cols-3">
            {[
              [ScanSearch, "1. Scan", "Enter a domain you own and confirm you're authorized. ShipSafe connects to the public site, follows its redirects safely and inspects HTTPS, TLS, headers and cookies."],
              [ShieldCheck, "2. Get evidence", "Every finding shows what was actually observed: the header value, the redirect chain, the certificate date. Nothing is guessed."],
              [Wrench, "3. Fix it", "An open model on Nebius ranks what to fix first and writes configuration for your stack: Next.js, Express, Nginx, Vercel and more."],
            ].map(([Icon, t, b]) => {
              const I = Icon as typeof ScanSearch;
              return (
                <li key={t as string} className="rounded-xl border border-line bg-panel/60 p-6">
                  <I className="h-5 w-5 text-cyan" aria-hidden />
                  <h3 className="mt-4 font-medium">{t as string}</h3>
                  <p className="mt-2 text-sm leading-relaxed text-muted">{b as string}</p>
                </li>
              );
            })}
          </ol>
        </div>
      </section>

      {/* Checks */}
      <section id="checks" className="border-t border-line/70 bg-panel/30">
        <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6">
          <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">What ShipSafe checks</h2>
          <p className="mt-3 max-w-2xl text-muted">Passive checks only: ordinary requests a browser would make, read carefully.</p>
          <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {CHECKS.map(({ icon: Icon, title, body }) => (
              <div key={title} className="rounded-xl border border-line bg-panel/70 p-5">
                <div className="flex items-center gap-2">
                  <Icon className="h-4 w-4 text-violet-2" aria-hidden />
                  <h3 className="font-medium">{title}</h3>
                </div>
                <p className="mt-2 text-sm leading-relaxed text-muted">{body}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Why */}
      <section className="border-t border-line/70">
        <div className="mx-auto grid max-w-6xl gap-10 px-4 py-20 sm:px-6 md:grid-cols-2">
          <div>
            <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">Why developers need it</h2>
            <p className="mt-4 text-muted">
              AI coding tools make it possible to ship an app in an afternoon. Security configuration is the part that quietly gets skipped: a missing HSTS header, a session cookie without Secure, an HTTP endpoint that never redirects.
            </p>
            <p className="mt-4 text-muted">
              Most small teams don&apos;t have a security engineer. ShipSafe gives you the first look one would take, with the evidence and the exact config to fix it.
            </p>
          </div>
          <ul className="space-y-3 text-sm">
            {[
              "Evidence for every finding, straight from your site's responses",
              "Fixes written for your stack, not generic advice",
              "Deterministic scoring you can reproduce",
              "Honest about its limits: unassessed is never shown as passed",
            ].map((t) => (
              <li key={t} className="flex items-start gap-3 rounded-lg border border-line bg-panel/60 p-4">
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-300" aria-hidden />
                {t}
              </li>
            ))}
          </ul>
        </div>
      </section>

      {/* Agent */}
      <section id="agent" className="border-t border-line/70 bg-panel/30">
        <div className="mx-auto grid max-w-6xl gap-10 px-4 py-20 sm:px-6 lg:grid-cols-2 lg:items-center">
          <div>
            <p className="text-sm font-medium text-cyan">Fetch.ai · ASI:One</p>
            <h2 className="mt-2 text-2xl font-semibold tracking-tight sm:text-3xl">Hire the ShipSafe Security Agent</h2>
            <p className="mt-4 text-muted">
              ShipSafe Security Agent speaks the Agent Chat Protocol and is built to be discovered through ASI:One. Ask for a website security check, name your domain, confirm you&apos;re authorized, and the agent runs this same scanner and replies with the score, the most important weaknesses, their evidence and prioritized fixes, without leaving the chat.
            </p>
            <p className="mt-4 text-sm text-dim">The agent and this website use the same scanning engine and the same reports.</p>
          </div>
          <div className="space-y-3 rounded-2xl border border-line-2 bg-panel/90 p-5 text-sm">
            {[
              ["user", "Find an agent that can check whether my website is secure."],
              ["agent", "I can assess your website's publicly observable security configuration. Which domain would you like me to assess?"],
              ["user", "Please check mywebsite.com. I own this domain."],
              ["agent", "Please confirm that you authorize this assessment of mywebsite.com. Reply YES to start."],
              ["user", "YES"],
              ["agent", "Assessment complete: score, coverage, top findings with evidence, and fixes for your stack…"],
            ].map(([who, text], i) => (
              <div key={i} className={`flex gap-2 ${who === "user" ? "justify-end" : ""}`}>
                {who === "agent" ? <MessageSquare className="mt-1 h-4 w-4 shrink-0 text-violet-2" aria-hidden /> : null}
                <p className={`max-w-[85%] rounded-xl px-3 py-2 ${who === "user" ? "bg-violet/25" : "bg-panel-2"}`}>{text}</p>
              </div>
            ))}
            <p className="pt-1 text-xs text-dim">Example conversation flow.</p>
          </div>
        </div>
      </section>

      {/* FAQ */}
      <section id="faq" className="border-t border-line/70">
        <div className="mx-auto max-w-3xl px-4 py-20 sm:px-6">
          <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">FAQ</h2>
          <div className="mt-8 divide-y divide-line rounded-xl border border-line bg-panel/60">
            {FAQ.map(([q, a]) => (
              <details key={q} className="group p-5">
                <summary className="cursor-pointer list-none font-medium marker:hidden">
                  <span className="flex items-center justify-between gap-4">
                    {q}
                    <span className="text-dim transition group-open:rotate-45">+</span>
                  </span>
                </summary>
                <p className="mt-3 text-sm leading-relaxed text-muted">{a}</p>
              </details>
            ))}
          </div>
        </div>
      </section>
    </>
  );
}
