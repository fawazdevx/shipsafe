"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { ArrowRight, Loader2, Lock } from "lucide-react";
import { api, ApiError, checkUrl } from "@/lib/api";

/** Public demo targets the API scans without an ownership confirmation (mirror of DEMO_HOSTS in backend/src/server.ts). */
const DEMO_HOSTS = ["example.com", "github.com", "expired.badssl.com"];

export default function ScanForm() {
  const router = useRouter();
  const [url, setUrl] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function demo(host: string) {
    setError(null);
    setBusy(true);
    try {
      const s = await api.startScan(host, false, true);
      router.push(`/report/${s.scanId}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Something went wrong. Please try again.");
      setBusy(false);
    }
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const problem = checkUrl(url);
    if (problem) return setError(problem);
    if (!authorized) return setError("Please confirm you own this website or are authorized to assess it.");
    setError(null);
    setBusy(true);
    try {
      const s = await api.startScan(url, true);
      router.push(`/report/${s.scanId}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Something went wrong. Please try again.");
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="w-full" noValidate>
      <div className="flex flex-col gap-2 rounded-2xl border border-line-2 bg-panel p-2 shadow-film sm:flex-row">
        <label htmlFor="target" className="sr-only">Website address</label>
        <div className="flex flex-1 items-center gap-2 px-3">
          <Lock className="h-4 w-4 shrink-0 text-dim" aria-hidden />
          <input
            id="target"
            name="target"
            inputMode="url"
            autoComplete="url"
            spellCheck={false}
            placeholder="yourwebsite.com"
            value={url}
            onChange={(e) => {
              setUrl(e.target.value);
              setError(null);
            }}
            className="h-12 w-full bg-transparent text-base text-ink placeholder:text-dim focus:outline-none"
            aria-invalid={!!error}
            aria-describedby="scan-error"
          />
        </div>
        <button
          type="submit"
          disabled={busy}
          className="inline-flex h-12 items-center justify-center gap-2 rounded-xl bg-ink px-6 font-medium text-paper transition hover:bg-ink-2 disabled:opacity-60"
        >
          {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : null}
          {busy ? "Starting…" : "Scan your website"}
          {!busy ? <ArrowRight className="h-4 w-4" aria-hidden /> : null}
        </button>
      </div>
      <label className="mt-3 flex cursor-pointer items-start gap-2.5 text-left text-sm text-muted">
        <input
          type="checkbox"
          checked={authorized}
          onChange={(e) => {
            setAuthorized(e.target.checked);
            setError(null);
          }}
          className="mt-0.5 h-4 w-4 shrink-0 accent-ink"
        />
        <span>I own this website or am authorized to assess it. ShipSafe sends a few ordinary, non-invasive requests.</span>
      </label>
      <div className="mt-3 flex flex-wrap items-center gap-2 text-left text-sm text-muted">
        <span>No site to hand? One-click demo scan:</span>
        {DEMO_HOSTS.map((h) => (
          <button
            key={h}
            type="button"
            disabled={busy}
            onClick={() => demo(h)}
            className="rounded-full border border-line-2 px-3 py-1 font-mono text-xs text-ink transition hover:bg-panel disabled:opacity-60"
          >
            {h}
          </button>
        ))}
      </div>
      <p id="scan-error" role="alert" className="mt-2 min-h-5 text-sm text-danger">
        {error}
      </p>
    </form>
  );
}
