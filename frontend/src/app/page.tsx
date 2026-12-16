import Link from "next/link";
import {
  Bot,
  Cookie,
  EyeOff,
  FileWarning,
  KeyRound,
  Lock,
  Repeat,
  ScanSearch,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import ScanForm from "@/components/ScanForm";
import ScanFilm from "@/components/ScanFilm";
import CopyText from "@/components/CopyText";
import Reveal from "@/components/Reveal";

const AGENT_ADDRESS = "agent1qt0tze9y0xd7ljt4lezzrvulju44nxt8llw8xlcsukk4wsx4q92rupwclpm";

const TILE = ["bg-mint text-mint-ink", "bg-sky text-sky-ink", "bg-coral-soft text-coral"];

const CHECKS = [
  { icon: Lock, title: "HTTPS", body: "HTTPS availability, HTTP→HTTPS redirects, and redirects that downgrade back to HTTP." },
  { icon: KeyRound, title: "TLS certificate", body: "Trusted chain, expiry date, hostname match, issuer and negotiated TLS version." },
  { icon: ShieldCheck, title: "Security headers", body: "HSTS, Content-Security-Policy, X-Content-Type-Options and clickjacking protection. Missing and misconfigured are reported separately." },
  { icon: FileWarning, title: "Security policies", body: "Referrer-Policy, Permissions-Policy, COOP, CORP and security.txt." },
  { icon: Cookie, title: "Cookies", body: "Secure, HttpOnly, SameSite and lifetime. Cookie values are never stored." },
  { icon: EyeOff, title: "Information disclosure", body: "Server and X-Powered-By version leaks. Naming a platform is normal; exact versions help attackers." },
  { icon: Repeat, title: "Redirects", body: "Chain length, loops, cross-domain hops, and redirects to private addresses." },
];

const STEPS: [typeof ScanSearch, string, string][] = [
  [ScanSearch, "Scan", "Enter a domain you own and confirm you're authorized. ShipSafe connects to the public site, follows its redirects safely and inspects HTTPS, TLS, headers and cookies."],
  [ShieldCheck, "Get evidence", "Every finding shows what was actually observed: the header value, the redirect chain, the certificate date. Nothing is guessed."],
  [Wrench, "Fix it", "Get the order to fix things in and configuration for your stack: Next.js, Express, nginx, Vercel and more. With an AI analyst configured (an open model on Nebius), it also explains each finding in plain words."],
];

const FAQ: [string, string][] = [
  ["Is this a penetration test?", "No. ShipSafe performs a passive, preliminary configuration assessment: it makes a few ordinary GET requests and a TLS handshake, then inspects what your site returns. It does not try to exploit anything, guess passwords or inject payloads."],
  ["Which sites can I scan?", "Public websites you own or are authorized to assess, on standard ports 80 and 443. ShipSafe refuses private, internal and cloud-metadata addresses, and re-checks every redirect."],
  ["Does the AI decide my score?", "No. Every pass or fail comes from deterministic checks with the evidence attached. The AI analyst only explains, prioritizes and writes fixes for findings the scanner actually produced."],
  ["What happens if the AI is unavailable?", "The report still works. You get ShipSafe's built-in guidance and stack snippets, clearly labelled, instead of AI explanations."],
  ["How is the score calculated?", "Seven weighted categories (HTTPS 15, TLS 20, headers 25, cookies 15, disclosure 10, policies 10, redirects 5). Checks are worth points by severity; passes earn full points, warnings half. Any failed critical check caps the score at 40, and anything not assessed lowers coverage instead of counting as a pass."],
  ["Do you store my site's data?", "Reports keep the headers and certificate details needed as evidence. Cookie values and page content are never stored."],
];

// From the ASI:One conversation of 16 Dec 2026 (report text shortened, numbers unchanged).
const TRANSCRIPT: ["user" | "agent", string][] = [
  ["user", "@agent1qt0… check example.com"],
  ["agent", "I can run a passive security configuration assessment of example.com… Only assess sites you own or are authorized to test. Reply YES to confirm."],
  ["user", "@agent1qt0… YES"],
  ["agent", "ShipSafe assessment: example.com — Score 60/100 (D), coverage 100%. Top issue: HTTP does not redirect to HTTPS. Evidence: http://example.com/ → 200…"],
];

export default function Home() {
  return (
    <>
      <Reveal />
      {/* Hero */}
      <section id="scan" className="bg-grid">
        <div className="mx-auto grid max-w-6xl gap-12 px-4 pb-20 pt-14 sm:px-6 lg:grid-cols-[1.05fr_1fr] lg:items-center lg:gap-16 lg:pt-20">
          <div data-reveal>
            <p className="mb-5 inline-flex items-center gap-2 rounded-full border border-line-2 bg-panel/80 px-3 py-1 text-xs text-muted">
              <span className="h-1.5 w-1.5 rounded-full bg-coral-bright" aria-hidden /> Don&apos;t just ship fast. Ship securely.
            </p>
            <h1 className="text-[2.6rem] font-semibold leading-[1.05] tracking-tight sm:text-6xl">
              Your website is live.
              <br />
              But is it <span className="font-accent text-coral">secure?</span>
            </h1>
            <p className="mt-6 max-w-xl text-lg leading-relaxed text-muted">
              Scan your website, uncover security weaknesses, and get practical fixes with ShipSafe&apos;s AI security agent.
            </p>
            <div className="mt-8 max-w-xl">
              <ScanForm />
            </div>
            <Link href="#agent" className="inline-flex items-center gap-2 text-sm font-medium text-ink underline decoration-coral-bright decoration-2 underline-offset-4 hover:decoration-ink">
              <Bot className="h-4 w-4" aria-hidden /> Or hire the agent in ASI:One
            </Link>
          </div>
          <div data-reveal style={{ ["--i" as string]: 2 }}>
            <ScanFilm />
          </div>
        </div>
      </section>

      {/* How it works */}
      <section className="border-t border-line/80">
        <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6">
          <h2 data-reveal className="text-3xl font-semibold tracking-tight sm:text-4xl">
            How it <span className="font-accent text-coral">works</span>
          </h2>
          <ol className="relative mt-12 grid gap-6 md:grid-cols-3">
            <span className="pointer-events-none absolute left-8 right-8 top-8 hidden h-px bg-line-2 md:block" aria-hidden />
            {STEPS.map(([Icon, t, b], i) => (
              <li key={t} data-reveal style={{ ["--i" as string]: i }} className="relative rounded-2xl border border-line bg-panel p-6">
                <span className={`relative flex h-11 w-11 items-center justify-center rounded-xl ${TILE[i % 3]}`}>
                  <Icon className="h-5 w-5" aria-hidden />
                </span>
                <h3 className="mt-5 flex items-baseline gap-2 font-medium">
                  <span className="font-accent text-xl text-coral">{i + 1}.</span> {t}
                </h3>
                <p className="mt-2 text-sm leading-relaxed text-muted">{b}</p>
              </li>
            ))}
          </ol>
        </div>
      </section>

      {/* Checks */}
      <section id="checks" className="border-t border-line/80 bg-panel-2/60">
        <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6">
          <h2 data-reveal className="text-3xl font-semibold tracking-tight sm:text-4xl">
            What ShipSafe <span className="font-accent text-coral">checks</span>
          </h2>
          <p data-reveal className="mt-3 max-w-2xl text-muted">Passive checks only: ordinary requests a browser would make, read carefully.</p>
          <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {CHECKS.map(({ icon: Icon, title, body }, i) => (
              <div key={title} data-reveal style={{ ["--i" as string]: i % 3 }} className="rounded-2xl border border-line bg-panel p-5 transition hover:-translate-y-0.5 hover:border-line-2">
                <div className="flex items-center gap-3">
                  <span className={`flex h-9 w-9 items-center justify-center rounded-lg ${TILE[i % 3]}`}>
                    <Icon className="h-4 w-4" aria-hidden />
                  </span>
                  <h3 className="font-medium">{title}</h3>
                </div>
                <p className="mt-3 text-sm leading-relaxed text-muted">{body}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Why */}
      <section className="border-t border-line/80">
        <div className="mx-auto grid max-w-6xl gap-10 px-4 py-20 sm:px-6 md:grid-cols-2">
          <div data-reveal>
            <h2 className="text-3xl font-semibold tracking-tight sm:text-4xl">
              Why developers <span className="font-accent text-coral">need it</span>
            </h2>
            <p className="mt-5 leading-relaxed text-muted">
              AI coding tools make it possible to ship an app in an afternoon. Security configuration is the part that quietly gets skipped: a missing HSTS header, a session cookie without Secure, an HTTP endpoint that never redirects.
            </p>
            <p className="mt-4 leading-relaxed text-muted">
              Most small teams don&apos;t have a security engineer. ShipSafe gives you the first look one would take, with the evidence and the exact config to fix it.
            </p>
          </div>
          <ul className="space-y-3 text-sm">
            {[
              "Evidence for every finding, straight from your site's responses",
              "Fixes written for your stack, not generic advice",
              "Deterministic scoring you can reproduce",
              "Honest about its limits: unassessed is never shown as passed",
            ].map((t, i) => (
              <li key={t} data-reveal style={{ ["--i" as string]: i }} className="flex items-start gap-3 rounded-xl border border-line bg-panel p-4">
                <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-mint text-mint-ink">
                  <ShieldCheck className="h-3 w-3" aria-hidden />
                </span>
                {t}
              </li>
            ))}
          </ul>
        </div>
      </section>

      {/* Agent */}
      <section id="agent" className="border-t border-line/80 bg-band text-band-fg">
        <div className="mx-auto grid max-w-6xl gap-10 px-4 py-20 sm:px-6 lg:grid-cols-2 lg:items-center">
          <div data-reveal>
            <p className="text-sm font-medium text-coral-bright">Fetch.ai Agentverse · ASI:One</p>
            <h2 className="mt-2 text-3xl font-semibold tracking-tight sm:text-4xl">
              Hire the ShipSafe <span className="font-accent text-band-accent">Security Agent</span>
            </h2>
            <p className="mt-5 leading-relaxed text-band-fg/80">
              ShipSafe Security Agent speaks the Agent Chat Protocol and is registered on Agentverse. In ASI:One, mention it by its address with your domain, confirm you&apos;re authorized, and it runs this same scanner and replies with the score, the most important weaknesses, their evidence and fixes, without leaving the chat.
            </p>
            <div className="mt-6 max-w-md">
              <p className="mb-2 text-xs uppercase tracking-wider text-band-fg/60">Agent address</p>
              <CopyText text={AGENT_ADDRESS} label="Copy the ShipSafe agent address" />
            </div>
          </div>
          <div data-reveal style={{ ["--i" as string]: 2 }} className="space-y-3 rounded-[22px] border border-white/10 bg-white/5 p-5 text-sm">
            {TRANSCRIPT.map(([who, text], i) => (
              <div key={i} className={`flex ${who === "user" ? "justify-end" : ""}`}>
                <p className={`max-w-[88%] rounded-2xl px-3.5 py-2.5 leading-relaxed ${who === "user" ? "bg-coral-bright text-on-accent" : "bg-bubble text-bubble-fg"}`}>
                  {who === "agent" ? <span className="mb-0.5 block text-[11px] font-medium text-bubble-label">ShipSafe Security Agent</span> : null}
                  {text}
                </p>
              </div>
            ))}
            <p className="pt-1 text-xs text-band-fg/60">From a real ASI:One conversation, 16 Dec 2026. Replies shortened.</p>
          </div>
        </div>
      </section>

      {/* FAQ */}
      <section id="faq" className="border-t border-line/80">
        <div className="mx-auto max-w-3xl px-4 py-20 sm:px-6">
          <h2 data-reveal className="text-3xl font-semibold tracking-tight sm:text-4xl">
            Questions, <span className="font-accent text-coral">answered</span>
          </h2>
          <div data-reveal className="mt-8 divide-y divide-line rounded-2xl border border-line bg-panel">
            {FAQ.map(([q, a]) => (
              <details key={q} className="group p-5">
                <summary className="cursor-pointer list-none font-medium marker:hidden">
                  <span className="flex items-center justify-between gap-4">
                    {q}
                    <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-panel-2 text-muted transition group-open:rotate-45" aria-hidden>+</span>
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
