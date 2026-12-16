"use client";

import { useEffect, useRef, useState } from "react";
import { Pause, Play, RotateCcw } from "lucide-react";
import { ScoreRing, SeverityBadge } from "./ui";

/**
 * A 12-second loop of a real ShipSafe assessment of example.com (run 2026-12-16): every number, status,
 * evidence line and fix below is copied from that report. Nothing here is invented.
 * One elapsed-time clock drives a deterministic scene function, so playback, pausing and the
 * reduced-motion still all render through the same `frame(t)`.
 */
const LOOP = 12;
const CATEGORIES: { label: string; score: number | null; note: string }[] = [
  { label: "HTTPS", score: 73, note: "73%" },
  { label: "TLS certificate", score: 100, note: "100%" },
  { label: "Security headers", score: 0, note: "0%" },
  { label: "Cookies", score: null, note: "none set" },
  { label: "Disclosure", score: 100, note: "100%" },
  { label: "Policies", score: 50, note: "50%" },
  { label: "Redirects", score: 100, note: "100%" },
];
const FINDING = {
  title: "HTTP does not redirect to HTTPS",
  evidence: "http://example.com/ → 200",
  fix: "server { listen 80; return 301 https://$host$request_uri; }",
};
const URL_TEXT = "example.com";
const START = 7.2; // the loop opens on the strongest frame: the result with the top finding open

const clamp = (u: number) => Math.max(0, Math.min(1, u));
const span = (t: number, a: number, b: number) => clamp((t - a) / (b - a));
const smoother = (u: number) => u * u * u * (10 - 15 * u + 6 * u * u); // camera
const arrive = (u: number) => 1 - (1 - u) ** 3; // quick arrival

function barColor(score: number | null) {
  if (score === null) return "bg-line-2";
  if (score >= 90) return "bg-mint-ink";
  if (score >= 50) return "bg-amber-500";
  return "bg-coral";
}

function frame(t: number) {
  const out = 1 - span(t, 11.2, 11.9); // fade to the loop seam
  return {
    typed: Math.round(URL_TEXT.length * span(t, 0.1, 0.9)),
    press: t > 0.95 && t < 1.1,
    scanning: t >= 1.0 && t < 4.0,
    rows: CATEGORIES.map((_, i) => arrive(span(t, 1.2 + i * 0.36, 1.6 + i * 0.36)) * out),
    bars: CATEGORIES.map((_, i) => smoother(span(t, 1.4 + i * 0.36, 2.1 + i * 0.36))),
    ring: smoother(span(t, 3.9, 5.4)) * out,
    pointer: smoother(span(t, 5.5, 6.3)),
    tap: t > 6.3 && t < 6.45,
    open: arrive(span(t, 6.4, 6.95)) * (1 - span(t, 10.6, 11.2)),
    out,
  };
}

export default function ScanFilm() {
  const [t, setT] = useState(START); // first paint: the opened result, readable before scripts run
  const [playing, setPlaying] = useState(true);
  const [reduced, setReduced] = useState(false);
  const [visible, setVisible] = useState(true);
  const root = useRef<HTMLDivElement>(null);
  const clock = useRef({ last: 0, t: 0 });

  useEffect(() => {
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const set = () => setReduced(mq.matches);
    set();
    mq.addEventListener("change", set);
    const io = new IntersectionObserver(([e]) => setVisible(e.isIntersecting), { threshold: 0.15 });
    if (root.current) io.observe(root.current);
    const onVis = () => setVisible(!document.hidden);
    document.addEventListener("visibilitychange", onVis);
    clock.current.t = START;
    return () => {
      mq.removeEventListener("change", set);
      io.disconnect();
      document.removeEventListener("visibilitychange", onVis);
    };
  }, []);

  useEffect(() => {
    if (reduced) {
      setT(START + 1.8);
      return;
    }
    if (!playing || !visible) return;
    let raf = 0;
    clock.current.last = performance.now();
    const step = (now: number) => {
      const dt = Math.min(0.1, (now - clock.current.last) / 1000);
      clock.current.last = now;
      clock.current.t = (clock.current.t + dt) % LOOP;
      setT(clock.current.t);
      raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [playing, visible, reduced]);

  const f = frame(t);
  const replay = () => {
    clock.current.t = 0;
    setT(0);
    setPlaying(true);
  };

  return (
    <figure ref={root} className="relative" aria-label="Animated example: a real ShipSafe assessment of example.com scoring 60 out of 100, grade D">
      <div className="overflow-hidden rounded-[22px] border border-line-2 bg-panel shadow-[0_30px_80px_-30px_rgba(14,42,35,0.35)]">
        {/* Browser chrome */}
        <div className="flex items-center gap-3 border-b border-line bg-panel-2 px-4 py-3">
          <div className="flex gap-1.5" aria-hidden>
            <span className="h-2.5 w-2.5 rounded-full bg-coral-bright/70" />
            <span className="h-2.5 w-2.5 rounded-full bg-amber-300" />
            <span className="h-2.5 w-2.5 rounded-full bg-mint-ink/50" />
          </div>
          <div className="flex h-8 flex-1 items-center rounded-full border border-line bg-panel px-3 font-mono text-[13px] text-ink">
            <span className="truncate">{URL_TEXT.slice(0, f.typed)}</span>
            {f.typed < URL_TEXT.length && !reduced ? <span className="ml-px inline-block h-4 w-px animate-pulse bg-ink" aria-hidden /> : null}
          </div>
          <span
            className="rounded-full bg-ink px-3 py-1 text-xs font-medium text-paper transition-transform"
            style={{ transform: f.press ? "scale(0.94)" : "none" }}
          >
            {f.scanning ? "Scanning…" : "Scan"}
          </span>
        </div>

        <div className="grid gap-5 p-5 sm:grid-cols-[1fr_auto] sm:p-6">
          {/* Category rows */}
          <ul className="space-y-2.5" aria-hidden>
            {CATEGORIES.map((c, i) => (
              <li
                key={c.label}
                className="grid grid-cols-[7.5rem_1fr_3.6rem] items-center gap-3 text-sm"
                style={{ opacity: f.rows[i], transform: `translateX(${(1 - f.rows[i]) * -10}px)` }}
              >
                <span className="truncate text-muted">{c.label}</span>
                <span className="h-1.5 overflow-hidden rounded-full bg-panel-2">
                  <span
                    className={`block h-full rounded-full ${barColor(c.score)}`}
                    style={{ width: `${(c.score ?? 0) * f.bars[i]}%` }}
                  />
                </span>
                <span className="text-right tabular-nums text-xs text-dim">{c.note}</span>
              </li>
            ))}
          </ul>
          <div className="flex items-center justify-center sm:block" style={{ opacity: 0.3 + 0.7 * f.ring }}>
            <ScoreRing score={60} grade="D" size={112} progress={f.ring} />
          </div>
        </div>

        {/* Top finding: the pointer lands on it and it opens to its evidence and fix */}
        <div className="relative min-h-[14.5rem] px-5 pb-5 sm:px-6 sm:pb-6" aria-hidden>
          <div
            className="rounded-xl border border-line bg-paper"
            style={{ opacity: Math.max(0.35, f.out * (0.35 + 0.65 * span(t, 5.2, 5.6))), boxShadow: f.open > 0 ? `0 12px 30px -18px rgba(14,42,35,${0.5 * f.open})` : "none" }}
          >
            <div className="flex items-center gap-3 px-4 py-3">
              <SeverityBadge severity="high" />
              <span className="truncate text-sm font-medium">{FINDING.title}</span>
            </div>
            <div className="grid transition-none" style={{ gridTemplateRows: `${f.open}fr` }}>
              <div className="overflow-hidden">
                <div className="space-y-2 border-t border-line px-4 pb-4 pt-3" style={{ opacity: f.open }}>
                  <p className="text-[11px] font-medium uppercase tracking-wider text-dim">Evidence (observed)</p>
                  <p className="rounded-md bg-ink px-3 py-2 font-mono text-xs text-mint">{FINDING.evidence}</p>
                  <p className="text-[11px] font-medium uppercase tracking-wider text-dim">Fix · nginx</p>
                  <p className="overflow-x-auto whitespace-nowrap rounded-md bg-ink px-3 py-2 font-mono text-xs text-paper">{FINDING.fix}</p>
                </div>
              </div>
            </div>
          </div>
          {/* Pointer */}
          {!reduced ? (
            <svg
              viewBox="0 0 24 24"
              className="pointer-events-none absolute h-6 w-6 drop-shadow"
              style={{
                left: `calc(${88 - 50 * f.pointer}% )`,
                top: `${-70 + 92 * f.pointer}px`,
                opacity: f.pointer > 0 && f.out > 0.05 && f.open < 0.98 ? 1 : 0,
                transform: f.tap ? "scale(0.85)" : "none",
              }}
            >
              <path d="M4 2l15 9-6.5 1.6L9.6 19z" fill="#0e2a23" stroke="#fbf7ef" strokeWidth="1.5" strokeLinejoin="round" />
            </svg>
          ) : null}
        </div>
      </div>

      <figcaption className="mt-3 flex items-center justify-between gap-3 text-xs text-dim">
        <span>A real ShipSafe scan of example.com, 16 Dec 2026.</span>
        {!reduced ? (
          <span className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => setPlaying((p) => !p)}
              className="inline-flex h-7 w-7 items-center justify-center rounded-full border border-line bg-panel text-muted hover:text-ink"
              aria-label={playing ? "Pause animation" : "Play animation"}
            >
              {playing ? <Pause className="h-3.5 w-3.5" aria-hidden /> : <Play className="h-3.5 w-3.5" aria-hidden />}
            </button>
            <button
              type="button"
              onClick={replay}
              className="inline-flex h-7 w-7 items-center justify-center rounded-full border border-line bg-panel text-muted hover:text-ink"
              aria-label="Replay animation"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden />
            </button>
          </span>
        ) : null}
      </figcaption>
    </figure>
  );
}
