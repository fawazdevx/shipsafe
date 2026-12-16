"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import { AlertTriangle, Check, ChevronDown, Copy, Loader2, RefreshCw, Send, Sparkles } from "lucide-react";
import {
  api,
  ApiError,
  CATEGORY_LABELS,
  STACKS,
  type Analysis,
  type Finding,
  type Report,
  type ScanStatus,
  type Severity,
} from "@/lib/api";
import { ScoreRing, SeverityBadge, StatusLabel } from "./ui";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
const CHECK_STEPS = ["Validating target and resolving DNS", "HTTPS and redirect chains", "TLS certificate", "Security headers and policies", "Cookies and disclosure"];

export default function ReportView() {
  const params = useParams<{ id: string }>();
  const id = params.id;
  const [status, setStatus] = useState<ScanStatus | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    let stop = false;
    const t0 = Date.now();
    const tick = setInterval(() => setElapsed(Math.floor((Date.now() - t0) / 1000)), 500);
    (async () => {
      for (let i = 0; i < 240 && !stop; i++) {
        try {
          const s = await api.scan(id);
          if (stop) return;
          setStatus(s);
          if (s.status === "done") {
            setReport(await api.report(id));
            return;
          }
          if (s.status === "error") return;
        } catch (e) {
          if (stop) return;
          setError(e instanceof ApiError ? e.message : "Could not load this scan.");
          return;
        }
        await new Promise((r) => setTimeout(r, 800));
      }
      if (!stop) setError("The assessment is taking longer than expected. Refresh to check again.");
    })().finally(() => clearInterval(tick));
    return () => {
      stop = true;
      clearInterval(tick);
    };
  }, [id]);

  if (error) return <Problem title="Couldn't load this assessment" message={error} />;
  if (status?.status === "error")
    return <Problem title="The assessment could not be completed" message={status.error?.message ?? "Unknown error."} target={status.target} />;
  if (!report) return <Progress target={status?.target} elapsed={elapsed} status={status?.status} />;
  return <ReportBody report={report} />;
}

function Problem({ title, message, target }: { title: string; message: string; target?: string }) {
  return (
    <div className="mx-auto max-w-2xl px-4 py-20 sm:px-6">
      <div className="rounded-2xl border border-rose-400/30 bg-rose-500/5 p-6">
        <div className="flex items-center gap-2 text-rose-300">
          <AlertTriangle className="h-5 w-5" aria-hidden />
          <h1 className="font-semibold">{title}</h1>
        </div>
        {target ? <p className="mt-2 font-mono text-sm text-muted">{target}</p> : null}
        <p className="mt-3 text-sm text-muted">{message}</p>
        <p className="mt-3 text-sm text-dim">No score was produced, because ShipSafe only reports results from checks that actually ran.</p>
        <Link href="/#scan" className="mt-5 inline-flex items-center gap-2 rounded-lg bg-violet px-4 py-2 text-sm font-medium hover:bg-violet-2">
          <RefreshCw className="h-4 w-4" aria-hidden /> Try another scan
        </Link>
      </div>
    </div>
  );
}

function Progress({ target, elapsed, status }: { target?: string; elapsed: number; status?: string }) {
  return (
    <div className="mx-auto max-w-2xl px-4 py-20 sm:px-6" aria-live="polite">
      <div className="rounded-2xl border border-line-2 bg-panel/80 p-6">
        <div className="flex items-center gap-3">
          <Loader2 className="h-5 w-5 animate-spin text-cyan" aria-hidden />
          <div>
            <h1 className="font-semibold">{status === "queued" ? "Waiting for a free scanner…" : "Assessing your website"}</h1>
            {target ? <p className="font-mono text-sm text-muted">{target}</p> : null}
          </div>
          <span className="ml-auto text-sm tabular-nums text-dim">{elapsed}s</span>
        </div>
        <ul className="mt-6 space-y-2 text-sm text-muted">
          {CHECK_STEPS.map((s) => (
            <li key={s} className="flex items-center gap-2">
              <span className="h-1.5 w-1.5 rounded-full bg-violet-2/70" aria-hidden /> {s}
            </li>
          ))}
        </ul>
        <p className="mt-5 text-xs text-dim">These checks run in parallel and usually finish in under 15 seconds.</p>
      </div>
    </div>
  );
}

function ReportBody({ report }: { report: Report }) {
  const [filter, setFilter] = useState<Severity | "all" | "passed">("all");
  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const issues = useMemo(
    () =>
      report.findings
        .filter((f) => f.status === "fail" || f.status === "warning")
        .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || (a.status === "fail" ? -1 : 1)),
    [report],
  );
  const passed = report.findings.filter((f) => f.status === "pass");
  const other = report.findings.filter((f) => f.status === "not_assessed" || f.status === "not_applicable");
  const shown = filter === "all" ? issues : filter === "passed" ? passed : issues.filter((f) => f.severity === filter);
  const remByFinding = new Map(analysis?.remediations.map((r) => [r.findingId, r]) ?? []);

  return (
    <div className="mx-auto max-w-6xl px-4 py-10 sm:px-6">
      {/* Summary */}
      <section className="grid gap-6 rounded-2xl border border-line-2 bg-panel/80 p-6 md:grid-cols-[auto_1fr_auto] md:items-center">
        <ScoreRing score={report.score} grade={report.grade} />
        <div className="min-w-0">
          <p className="text-xs uppercase tracking-wider text-dim">Security assessment</p>
          <h1 className="truncate text-2xl font-semibold">{report.hostname}</h1>
          <p className="mt-1 text-sm text-muted">
            {new Date(report.finishedAt).toLocaleString()} · coverage {report.coverage}% · scanner v{report.scannerVersion}
          </p>
          {report.cappedByCritical ? (
            <p className="mt-2 text-sm text-rose-300">Score capped at 40 because a critical check failed.</p>
          ) : null}
          {report.grade === "Incomplete" ? (
            <p className="mt-2 text-sm text-amber-200">Coverage is below 60%, so no grade is given. Some checks could not run.</p>
          ) : null}
        </div>
        <dl className="grid grid-cols-5 gap-2 text-center md:w-80">
          {SEVERITIES.map((s) => (
            <div key={s} className="rounded-lg border border-line bg-panel-2 px-1 py-2">
              <dt className="text-[11px] capitalize text-dim">{s}</dt>
              <dd className="text-lg font-semibold tabular-nums">{report.counts[s]}</dd>
            </div>
          ))}
        </dl>
      </section>

      {/* Categories */}
      <section className="mt-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-4" aria-label="Category scores">
        {report.categories.map((c) => (
          <div key={c.category} className="rounded-xl border border-line bg-panel/60 p-4">
            <div className="flex items-baseline justify-between gap-2">
              <p className="text-sm">{CATEGORY_LABELS[c.category]}</p>
              <p className="text-sm tabular-nums text-muted">
                {c.assessed ? `${c.score}%` : c.applicable ? "not assessed" : "n/a"}
              </p>
            </div>
            <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-line">
              <div
                className="h-full rounded-full bg-gradient-to-r from-violet to-cyan"
                style={{ width: `${c.assessed ? c.score : 0}%` }}
              />
            </div>
            <p className="mt-2 text-xs text-dim">weight {c.weight}</p>
          </div>
        ))}
      </section>

      <div className="mt-8 grid gap-8 lg:grid-cols-[1fr_380px]">
        {/* Findings */}
        <section aria-label="Findings">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="mr-2 text-lg font-semibold">Findings</h2>
            {(["all", ...SEVERITIES, "passed"] as const).map((f) => {
              const n = f === "all" ? issues.length : f === "passed" ? passed.length : issues.filter((i) => i.severity === f).length;
              return (
                <button
                  key={f}
                  onClick={() => setFilter(f)}
                  className={`rounded-full border px-3 py-1 text-xs capitalize transition ${filter === f ? "border-violet bg-violet/20 text-white" : "border-line text-muted hover:text-white"}`}
                  aria-pressed={filter === f}
                >
                  {f === "all" ? "All issues" : f} <span className="tabular-nums text-dim">{n}</span>
                </button>
              );
            })}
          </div>
          <div className="mt-4 space-y-3">
            {shown.length === 0 ? (
              <p className="rounded-xl border border-line bg-panel/60 p-6 text-sm text-muted">
                {filter === "all" ? "No issues found: every assessed check passed." : "Nothing in this filter."}
              </p>
            ) : (
              shown.map((f) => <FindingCard key={f.id} f={f} rem={remByFinding.get(f.id)} />)
            )}
          </div>
          {other.length ? (
            <details className="mt-6 rounded-xl border border-line bg-panel/40 p-4 text-sm">
              <summary className="cursor-pointer text-muted">{other.length} check(s) not assessed or not applicable</summary>
              <ul className="mt-3 space-y-2">
                {other.map((f) => (
                  <li key={f.id}>
                    <StatusLabel status={f.status} /> <span className="text-muted">{f.title}</span>
                    <p className="font-mono text-xs text-dim">{f.evidence}</p>
                  </li>
                ))}
              </ul>
            </details>
          ) : null}
          <div className="mt-6 rounded-xl border border-line bg-panel/40 p-4 text-sm text-muted">
            <h3 className="font-medium text-white">Assessment limitations</h3>
            <ul className="mt-2 list-disc space-y-1 pl-5">
              {report.limitations.map((l) => (
                <li key={l}>{l}</li>
              ))}
            </ul>
          </div>
        </section>

        {/* Analyst */}
        <AnalystPanel report={report} analysis={analysis} onAnalysis={setAnalysis} />
      </div>
    </div>
  );
}

function FindingCard({ f, rem }: { f: Finding; rem?: Analysis["remediations"][number] }) {
  const [open, setOpen] = useState(f.severity === "critical" || f.severity === "high");
  return (
    <article className="rounded-xl border border-line bg-panel/70">
      <button onClick={() => setOpen(!open)} className="flex w-full items-start gap-3 p-4 text-left" aria-expanded={open}>
        <SeverityBadge severity={f.severity} />
        <div className="min-w-0 flex-1">
          <h3 className="font-medium">{f.title}</h3>
          <p className="mt-0.5 text-xs text-dim">
            {CATEGORY_LABELS[f.category]} · <StatusLabel status={f.status} /> · {f.id} · confidence {f.confidence}
          </p>
        </div>
        <ChevronDown className={`mt-1 h-4 w-4 shrink-0 text-dim transition ${open ? "rotate-180" : ""}`} aria-hidden />
      </button>
      {open ? (
        <div className="space-y-4 border-t border-line px-4 pb-4 pt-3 text-sm">
          <p className="text-muted">{f.description}</p>
          <div>
            <p className="text-xs font-medium uppercase tracking-wider text-dim">Evidence (observed)</p>
            <pre className="mt-1 overflow-x-auto whitespace-pre-wrap break-all rounded-lg bg-ink p-3 font-mono text-xs text-cyan/90">{f.evidence}</pre>
          </div>
          {f.impact ? (
            <p>
              <span className="text-dim">Potential impact: </span>
              <span className="text-muted">{f.impact}</span>
            </p>
          ) : null}
          {f.recommendation ? (
            <p>
              <span className="text-dim">Recommendation: </span>
              {f.recommendation}
            </p>
          ) : null}
          {f.remediation ? <CodeBlock label="Fix" code={f.remediation} /> : null}
          {rem ? (
            <div className="rounded-lg border border-violet/30 bg-violet/5 p-3">
              <p className="flex items-center gap-1.5 text-xs font-medium text-violet-2">
                <Sparkles className="h-3.5 w-3.5" aria-hidden /> Analyst guidance
              </p>
              {rem.whyItMatters ? <p className="mt-2 text-muted">{rem.whyItMatters}</p> : null}
              {rem.solution ? <p className="mt-2">{rem.solution}</p> : null}
              {rem.configuration ? <CodeBlock label="Configuration" code={rem.configuration} /> : null}
              {rem.example ? <CodeBlock label="Example" code={rem.example} /> : null}
              {rem.verification ? <p className="mt-2 text-xs text-dim">Verify: {rem.verification}</p> : null}
            </div>
          ) : null}
        </div>
      ) : null}
    </article>
  );
}

function CodeBlock({ label, code }: { label: string; code: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="mt-2">
      <div className="flex items-center justify-between">
        <p className="text-xs font-medium uppercase tracking-wider text-dim">{label}</p>
        <button
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(code);
              setCopied(true);
              setTimeout(() => setCopied(false), 1500);
            } catch {
              setCopied(false);
            }
          }}
          className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs text-muted hover:text-white"
        >
          {copied ? <Check className="h-3.5 w-3.5 text-emerald-300" aria-hidden /> : <Copy className="h-3.5 w-3.5" aria-hidden />}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre className="mt-1 overflow-x-auto rounded-lg bg-ink p-3 font-mono text-xs text-slate-200">{code}</pre>
    </div>
  );
}

function AnalystPanel({ report, analysis, onAnalysis }: { report: Report; analysis: Analysis | null; onAnalysis: (a: Analysis) => void }) {
  const [stack, setStack] = useState("nextjs");
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [chat, setChat] = useState<{ role: "user" | "assistant"; content: string; source?: string }[]>([]);
  const [asking, setAsking] = useState(false);
  const endRef = useRef<HTMLDivElement>(null);

  const run = useCallback(async () => {
    setLoading(true);
    setErr(null);
    try {
      onAnalysis(await api.analyze(report.id, stack));
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "Analysis failed.");
    } finally {
      setLoading(false);
    }
  }, [report.id, stack, onAnalysis]);

  async function send(e: React.FormEvent) {
    e.preventDefault();
    const question = q.trim();
    if (!question || asking) return;
    setQ("");
    const history = chat.map(({ role, content }) => ({ role, content }));
    setChat((c) => [...c, { role: "user", content: question }]);
    setAsking(true);
    try {
      const r = await api.ask(report.id, question, history);
      setChat((c) => [...c, { role: "assistant", content: r.answer, source: r.source === "nebius" ? r.model : "built-in fallback" }]);
    } catch (e) {
      setChat((c) => [...c, { role: "assistant", content: e instanceof ApiError ? e.message : "Couldn't get an answer.", source: "error" }]);
    } finally {
      setAsking(false);
      setTimeout(() => endRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" }), 50);
    }
  }

  return (
    <aside className="space-y-4 lg:sticky lg:top-20 lg:self-start">
      <div className="rounded-2xl border border-line-2 bg-panel/80 p-5">
        <h2 className="flex items-center gap-2 font-semibold">
          <Sparkles className="h-4 w-4 text-violet-2" aria-hidden /> AI security analyst
        </h2>
        <p className="mt-1 text-sm text-muted">Explains and prioritizes the findings above and writes fixes for your stack. It cannot change results.</p>
        <div className="mt-4 flex gap-2">
          <label htmlFor="stack" className="sr-only">Your stack</label>
          <select
            id="stack"
            value={stack}
            onChange={(e) => setStack(e.target.value)}
            className="h-10 flex-1 rounded-lg border border-line bg-panel-2 px-3 text-sm"
          >
            {STACKS.map((s) => (
              <option key={s.id} value={s.id}>{s.label}</option>
            ))}
          </select>
          <button onClick={run} disabled={loading} className="inline-flex h-10 items-center gap-2 rounded-lg bg-violet px-4 text-sm font-medium hover:bg-violet-2 disabled:opacity-60">
            {loading ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : null}
            {analysis ? "Re-run" : "Analyze"}
          </button>
        </div>
        {err ? <p className="mt-3 text-sm text-rose-300" role="alert">{err}</p> : null}
        {analysis ? (
          <div className="mt-4 space-y-3 text-sm">
            <p className="text-xs text-dim">
              {analysis.source === "nebius" ? `Generated by ${analysis.model} on Nebius Token Factory` : "ShipSafe built-in guidance (AI not used)"}
            </p>
            {analysis.notice ? <p className="rounded-lg bg-amber-400/10 p-2 text-xs text-amber-200">{analysis.notice}</p> : null}
            <p>{analysis.summary}</p>
            {analysis.priorities.length ? (
              <ol className="space-y-1.5">
                {analysis.priorities.slice(0, 5).map((p) => {
                  const f = report.findings.find((x) => x.id === p.findingId);
                  return (
                    <li key={p.findingId} className="flex gap-2">
                      <span className="tabular-nums text-violet-2">{p.rank}.</span>
                      <span>
                        <span className="font-medium">{f?.title ?? p.findingId}</span>
                        <span className="block text-xs text-dim">{p.reason}</span>
                      </span>
                    </li>
                  );
                })}
              </ol>
            ) : null}
            {analysis.stackSnippet ? <CodeBlock label={`All header fixes · ${STACKS.find((s) => s.id === analysis.stack)?.label ?? ""}`} code={analysis.stackSnippet} /> : null}
          </div>
        ) : null}
      </div>

      <div className="rounded-2xl border border-line-2 bg-panel/80 p-5">
        <h2 className="font-semibold">Ask about this report</h2>
        <div className="mt-3 max-h-80 space-y-3 overflow-y-auto text-sm" aria-live="polite">
          {chat.length === 0 ? <p className="text-dim">e.g. &ldquo;What should I fix first?&rdquo; or &ldquo;How do I add a CSP without breaking my analytics?&rdquo;</p> : null}
          {chat.map((m, i) => (
            <div key={i} className={m.role === "user" ? "text-right" : ""}>
              <p className={`inline-block max-w-full whitespace-pre-wrap rounded-xl px-3 py-2 text-left ${m.role === "user" ? "bg-violet/25" : "bg-panel-2"}`}>{m.content}</p>
              {m.source ? <p className="mt-1 text-[11px] text-dim">{m.source}</p> : null}
            </div>
          ))}
          {asking ? <Loader2 className="h-4 w-4 animate-spin text-dim" aria-label="Thinking" /> : null}
          <div ref={endRef} />
        </div>
        <form onSubmit={send} className="mt-3 flex gap-2">
          <label htmlFor="ask" className="sr-only">Question</label>
          <input id="ask" value={q} onChange={(e) => setQ(e.target.value)} maxLength={1000} placeholder="Ask a question…" className="h-10 flex-1 rounded-lg border border-line bg-panel-2 px-3 text-sm placeholder:text-dim" />
          <button type="submit" disabled={asking || !q.trim()} className="inline-flex h-10 w-10 items-center justify-center rounded-lg bg-violet hover:bg-violet-2 disabled:opacity-50" aria-label="Send">
            <Send className="h-4 w-4" aria-hidden />
          </button>
        </form>
      </div>
    </aside>
  );
}
