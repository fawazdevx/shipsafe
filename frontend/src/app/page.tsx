import Link from "next/link";
import {
  BadgeCheck,
  Bell,
  Bot,
  Code2,
  Cookie,
  EyeOff,
  FileWarning,
  KeyRound,
  Lock,
  Repeat,
  RotateCcw,
  ShieldCheck,
  Signature,
  Stamp,
} from "lucide-react";
import ScanForm from "@/components/ScanForm";
import ScanFilm from "@/components/ScanFilm";
import CopyText from "@/components/CopyText";
import Reveal from "@/components/Reveal";

const AGENT_ADDRESS = "agent1qt0tze9y0xd7ljt4lezzrvulju44nxt8llw8xlcsukk4wsx4q92rupwclpm";

const TILE = ["bg-mint text-mint-ink", "bg-sky text-sky-ink", "bg-coral-soft text-coral"];

// Real ShopperBot run against ShipSafe, 17 Dec 2026 (scores, grades and reasons exactly as returned).
const VERDICTS: { site: string; verdict: "stop" | "go"; score: string; reason: string; action: string }[] = [
  { site: "example.com", verdict: "stop", score: "60 · D", reason: "high: HTTP does not redirect to HTTPS", action: "Refused to pay" },
  { site: "github.com", verdict: "go", score: "95 · A", reason: "no failed critical, high or medium checks", action: "Proceeded to checkout" },
  { site: "expired.badssl.com", verdict: "stop", score: "Incomplete", reason: "critical: No working TLS service on port 443", action: "Refused to pay" },
];

const VERDICT_STYLE = {
  stop: "bg-danger-bg text-danger ring-danger-line",
  go: "bg-mint text-mint-ink ring-mint-ink/20",
};

const STEPS: [typeof Bot, string, string][] = [
  [Bot, "Ask", "Before it pays, signs up or sends data, an agent sends ShipSafe a TrustCheckRequest with the URL, over the Fetch.ai network."],
  [ShieldCheck, "Verdict", "ShipSafe runs a passive scan and applies fixed rules: stop on a failed critical or high check, caution on weak spots, go otherwise. No model decides."],
  [Signature, "Verify", "The answer is signed with ShipSafe's Fetch.ai agent key. The calling agent checks the signature itself; anyone can check it again on the verify page."],
];

const CHECKS = [
  { icon: Lock, title: "HTTPS", body: "HTTPS availability, HTTP→HTTPS redirects, and redirects that downgrade back to HTTP." },
  { icon: KeyRound, title: "TLS certificate", body: "Trusted chain, expiry date, hostname match, issuer and negotiated TLS version." },
  { icon: ShieldCheck, title: "Security headers", body: "HSTS, Content-Security-Policy, X-Content-Type-Options and clickjacking protection. Missing and misconfigured are reported separately." },
  { icon: Code2, title: "Third-party scripts", body: "Scripts from other domains without integrity checks, over plain HTTP, or from CDNs tied to the 2024 polyfill.io attack." },
  { icon: FileWarning, title: "Security policies", body: "Referrer-Policy, Permissions-Policy, COOP, CORP and security.txt." },
  { icon: Cookie, title: "Cookies", body: "Secure, HttpOnly, SameSite and lifetime. Cookie values are never stored." },
  { icon: EyeOff, title: "Information disclosure", body: "Server and X-Powered-By version leaks. Naming a platform is normal; exact versions help attackers." },
  { icon: Repeat, title: "Redirects", body: "Chain length, loops, cross-domain hops, and redirects to private addresses." },
];

const OWNER: [typeof Bot, string, string][] = [
  [RotateCcw, "Fix and prove", "Say \u201cI fixed it\u201d and ShipSafe rescans, then shows what was fixed, what got worse and what is still open."],
  [Bell, "Watch", "Ask it to watch your site. It rescans daily and messages you only when the score drops or a check starts failing."],
  [Stamp, "Signed badge", "Embed a badge that shows your latest signed grade and links to its verification."],
];

const PROTOCOL = `class TrustCheckRequest(Model):
    url: str

class TrustCheckResponse(Model):
    verdict: str        # go | caution | stop | unknown
    reasons: list[str]
    score: int | None
    grade: str | None
    digest: str | None  # SHA-256 of the report
    signer: str | None
    signature: str | None
    verify_url: str | None`;

const FAQ: [string, string][] = [
  ["Why would an agent trust ShipSafe's answer?", "It doesn't have to. Every verdict carries a SHA-256 digest of the report and ShipSafe's signature over it, made with its Fetch.ai agent key. The calling agent verifies it with the uagents SDK (Identity.verify_digest), and anyone can re-check it on the verify page. Changing any score, grade or check breaks the signature."],
  ["Does an AI decide the verdict or the score?", "No. Every pass or fail comes from a deterministic check with the evidence attached, and the verdict is a fixed rule over those results. An AI analyst only explains findings and writes fixes, when one is configured."],
  ["Is this a penetration test?", "No. ShipSafe performs a passive, preliminary configuration assessment: a few ordinary GET requests and a TLS handshake. It never tries to exploit anything, guess passwords or inject payloads."],
  ["Which sites can be checked?", "Public websites on ports 80 and 443. Agents can check any public site the way a visitor would. Owner features (scans in chat, rescans, watching) ask you to confirm you're authorized. Private, internal and cloud-metadata addresses are always refused."],
  ["What does \u201cunknown\u201d mean?", "ShipSafe couldn't complete the assessment (the site was down, or the scan failed). An unknown is never shown as a pass, and ShopperBot treats it as a reason not to pay."],
  ["How is the score calculated?", "Eight weighted categories (HTTPS 15, TLS 20, headers 25, cookies 15, disclosure 10, policies 10, redirects 5, third-party scripts 10), averaged over the categories that apply. Checks are worth points by severity; passes earn full points, warnings half. Any failed critical check caps the score at 40, and anything not assessed lowers coverage instead of counting as a pass."],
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
      <section className="bg-grid">
        <div className="mx-auto grid max-w-6xl gap-12 px-4 pb-20 pt-14 sm:px-6 lg:grid-cols-[1.05fr_1fr] lg:items-center lg:gap-16 lg:pt-20">
          <div data-reveal>
            <p className="mb-5 inline-flex items-center gap-2 rounded-full border border-line-2 bg-panel/80 px-3 py-1 text-xs text-muted">
              <span className="h-1.5 w-1.5 rounded-full bg-coral-bright" aria-hidden /> The security trust layer for AI agents
            </p>
            <h1 className="text-[2.6rem] font-semibold leading-[1.05] tracking-tight sm:text-6xl">
              Your agent is about to pay.
              <br />
              Should it <span className="font-accent text-coral">trust</span> the site?
            </h1>
            <p className="mt-6 max-w-xl text-lg leading-relaxed text-muted">
              Before an AI agent pays, signs up or sends data, it asks ShipSafe. A passive scan, fixed rules, and a go, caution or stop
              verdict signed with ShipSafe&apos;s Fetch.ai key, so nobody has to take it on faith.
            </p>
            <div className="mt-8 flex flex-wrap items-center gap-3">
              <Link href="#agent" className="inline-flex items-center gap-2 rounded-full bg-ink px-5 py-2.5 text-sm font-medium text-paper transition hover:bg-ink-2">
                <Bot className="h-4 w-4" aria-hidden /> Connect your agent
              </Link>
              <Link href="#scan" className="inline-flex items-center gap-2 rounded-full border border-line-2 px-5 py-2.5 text-sm font-medium text-ink transition hover:border-ink">
                Scan your own site
              </Link>
            </div>
          </div>

          <div data-reveal style={{ ["--i" as string]: 2 }} className="shadow-film rounded-[22px] border border-line bg-panel p-5">
            <div className="flex items-center justify-between gap-3 border-b border-line pb-3">
              <p className="flex items-center gap-2 text-sm font-medium">
                <Bot className="h-4 w-4 text-coral" aria-hidden /> ShopperBot asks ShipSafe
              </p>
              <span className="rounded-full bg-panel-2 px-2 py-0.5 font-mono text-[11px] text-muted">TrustCheck 1.0</span>
            </div>
            <ul className="mt-3 space-y-3">
              {VERDICTS.map((v, i) => (
                <li key={v.site} data-reveal style={{ ["--i" as string]: i + 3 }} className="rounded-2xl border border-line bg-paper/60 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-sm text-ink">{v.site}</span>
                    <span className={`rounded-full px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wide ring-1 ring-inset ${VERDICT_STYLE[v.verdict]}`}>
                      {v.verdict}
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs text-muted">
                    {v.score} · {v.reason}
                  </p>
                  <p className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
                    <span className="inline-flex items-center gap-1 text-mint-ink">
                      <BadgeCheck className="h-3.5 w-3.5" aria-hidden /> signature verified
                    </span>
                    <span className={v.verdict === "go" ? "text-ink" : "text-danger"}>ShopperBot: {v.action}</span>
                  </p>
                </li>
              ))}
            </ul>
            <p className="pt-3 text-xs text-muted">Real ShopperBot run against ShipSafe on live sites, 17 Dec 2026.</p>
          </div>
        </div>
      </section>

      {/* How it works */}
      <section className="border-t border-line/80">
        <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6">
          <h2 data-reveal className="text-3xl font-semibold tracking-tight sm:text-4xl">
            Ask, verdict, <span className="font-accent text-coral">verify</span>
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

      {/* For agents */}
      <section id="agent" className="border-t border-line/80 bg-band text-band-fg">
        <div className="mx-auto grid max-w-6xl gap-10 px-4 py-20 sm:px-6 lg:grid-cols-2 lg:items-center">
          <div data-reveal>
            <p className="text-sm font-medium text-coral-bright">For agents · Fetch.ai Agentverse</p>
            <h2 className="mt-2 text-3xl font-semibold tracking-tight sm:text-4xl">
              One message before <span className="font-accent text-band-accent">every checkout</span>
            </h2>
            <p className="mt-5 leading-relaxed text-band-fg/80">
              ShipSafe Security Agent speaks the ShipSafeTrustCheck protocol on Agentverse. Send it a URL, get back a signed verdict with
              the reasons. Treat <em>stop</em> and <em>unknown</em> as a no, and check the signature against the address below with{" "}
              <code className="rounded bg-white/10 px-1">Identity.verify_digest</code> from the uagents SDK.
            </p>
            <div className="mt-6 max-w-md">
              <p className="mb-2 text-xs uppercase tracking-wider text-band-fg/60">Agent address</p>
              <CopyText text={AGENT_ADDRESS} label="Copy the ShipSafe agent address" />
            </div>
          </div>
          <div data-reveal style={{ ["--i" as string]: 2 }} className="rounded-[22px] border border-white/10 bg-white/5 p-5">
            <p className="mb-3 text-xs uppercase tracking-wider text-band-fg/60">ShipSafeTrustCheck 1.0.0</p>
            <pre className="overflow-x-auto rounded-xl bg-code p-4 font-mono text-xs leading-relaxed text-code-fg">{PROTOCOL}</pre>
          </div>
        </div>
      </section>

      {/* For site owners */}
      <section id="scan" className="border-t border-line/80">
        <div className="mx-auto grid max-w-6xl gap-12 px-4 py-20 sm:px-6 lg:grid-cols-[1.05fr_1fr] lg:items-center lg:gap-16">
          <div data-reveal>
            <p className="text-sm font-medium text-coral">For site owners</p>
            <h2 className="mt-2 text-3xl font-semibold tracking-tight sm:text-4xl">
              Make sure agents <span className="font-accent text-coral">say go</span>
            </h2>
            <p className="mt-4 max-w-xl leading-relaxed text-muted">
              Scan a site you own to see what agents will see, with the evidence behind every finding and fixes for your stack.
            </p>
            <div className="mt-6 max-w-xl">
              <ScanForm />
            </div>
            <ul className="mt-6 grid gap-3 sm:grid-cols-3">
              {OWNER.map(([Icon, t, b], i) => (
                <li key={t} data-reveal style={{ ["--i" as string]: i }} className="rounded-2xl border border-line bg-panel p-4">
                  <span className={`flex h-8 w-8 items-center justify-center rounded-lg ${TILE[i % 3]}`}>
                    <Icon className="h-4 w-4" aria-hidden />
                  </span>
                  <h3 className="mt-3 text-sm font-medium">{t}</h3>
                  <p className="mt-1 text-xs leading-relaxed text-muted">{b}</p>
                </li>
              ))}
            </ul>
          </div>
          <div data-reveal style={{ ["--i" as string]: 2 }} className="space-y-6">
            <ScanFilm />
            <div className="space-y-3 rounded-[22px] border border-line bg-panel p-5 text-sm">
              <p className="text-xs uppercase tracking-wider text-muted">Or ask in ASI:One</p>
              {TRANSCRIPT.map(([who, text], i) => (
                <div key={i} className={`flex ${who === "user" ? "justify-end" : ""}`}>
                  <p className={`max-w-[88%] rounded-2xl px-3.5 py-2.5 leading-relaxed ${who === "user" ? "bg-coral-bright text-on-accent" : "bg-bubble text-bubble-fg"}`}>
                    {who === "agent" ? <span className="mb-0.5 block text-[11px] font-medium text-bubble-label">ShipSafe Security Agent</span> : null}
                    {text}
                  </p>
                </div>
              ))}
              <p className="pt-1 text-xs text-muted">From a real ASI:One conversation, 16 Dec 2026. Replies shortened.</p>
            </div>
          </div>
        </div>
      </section>

      {/* Checks */}
      <section id="checks" className="border-t border-line/80 bg-panel-2/60">
        <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6">
          <h2 data-reveal className="text-3xl font-semibold tracking-tight sm:text-4xl">
            What ShipSafe <span className="font-accent text-coral">checks</span>
          </h2>
          <p data-reveal className="mt-3 max-w-2xl text-muted">Passive checks only: ordinary requests a browser would make, read carefully.</p>
          <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {CHECKS.map(({ icon: Icon, title, body }, i) => (
              <div key={title} data-reveal style={{ ["--i" as string]: i % 4 }} className="rounded-2xl border border-line bg-panel p-5 transition hover:-translate-y-0.5 hover:border-line-2">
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
