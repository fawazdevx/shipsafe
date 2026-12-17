"use client";

import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import { BadgeCheck, Loader2, ShieldAlert, ShieldX } from "lucide-react";
import { api, ApiError, type Attestation, type TrustResult } from "@/lib/api";
import CopyText from "./CopyText";
import { ScoreRing } from "./ui";

const VERDICT: Record<TrustResult["verdict"], { label: string; tone: string; text: string }> = {
  go: { label: "Go", tone: "bg-mint text-mint-ink", text: "No failed critical, high or medium checks." },
  caution: { label: "Caution", tone: "bg-warn-bg text-warn", text: "Weak spots found. A person should look before trusting it with sensitive data." },
  stop: { label: "Stop", tone: "bg-danger-bg text-danger", text: "A serious check failed, or the assessment could not complete." },
  unknown: { label: "Unknown", tone: "bg-panel-2 text-muted", text: "No verdict. Missing evidence is never treated as a pass." },
};

function Row({ ok, label, detail }: { ok: boolean; label: string; detail: string }) {
  return (
    <li className="flex gap-3 py-3">
      {ok ? <BadgeCheck className="mt-0.5 h-5 w-5 shrink-0 text-mint-ink" aria-hidden /> : <ShieldX className="mt-0.5 h-5 w-5 shrink-0 text-danger" aria-hidden />}
      <div className="min-w-0">
        <p className="font-medium text-ink">
          {label}: <span className={ok ? "text-mint-ink" : "text-danger"}>{ok ? "yes" : "no"}</span>
        </p>
        <p className="mt-0.5 break-words text-sm text-muted">{detail}</p>
      </div>
    </li>
  );
}

export default function VerifyView() {
  const { id } = useParams<{ id: string }>();
  const [att, setAtt] = useState<Attestation | null>(null);
  const [trust, setTrust] = useState<TrustResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [unsigned, setUnsigned] = useState(false);

  useEffect(() => {
    let stop = false;
    (async () => {
      try {
        const t = await api.trust(id);
        if (stop) return;
        setTrust(t);
        try {
          const a = await api.attestation(id);
          if (!stop) setAtt(a);
        } catch (e) {
          if (!stop && e instanceof ApiError && e.status === 404) setUnsigned(true);
          else throw e;
        }
      } catch (e) {
        if (!stop) setError(e instanceof ApiError ? e.message : "Could not load this report.");
      }
    })();
    return () => {
      stop = true;
    };
  }, [id]);

  if (error) {
    return (
      <div className="mx-auto max-w-3xl px-4 py-16 sm:px-6">
        <p className="text-danger">{error}</p>
      </div>
    );
  }
  if (!trust) {
    return (
      <div className="mx-auto flex max-w-3xl items-center gap-2 px-4 py-16 text-muted sm:px-6">
        <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Checking the signature…
      </div>
    );
  }

  const v = VERDICT[trust.verdict];
  const pyCheck = att
    ? `from uagents_core.identity import Identity\nprint(Identity.verify_digest(\n    "${att.signer}",\n    bytes.fromhex("${att.digest}"),\n    "${att.signature}",\n))`
    : "";
  const embed = `<a href="${typeof window === "undefined" ? "" : window.location.origin}/verify/${id}"><img src="${api.badgeUrl(trust.hostname)}" alt="ShipSafe security grade for ${trust.hostname}"></a>`;

  return (
    <div className="mx-auto max-w-3xl px-4 py-12 sm:px-6">
      <p className="text-sm font-medium uppercase tracking-wider text-muted">Signed security verdict</p>
      <h1 className="mt-2 break-words text-3xl font-semibold text-ink sm:text-4xl">{trust.hostname}</h1>
      <p className="mt-2 text-sm text-muted">
        Scanned {new Date(trust.scannedAt).toLocaleString()} ·{" "}
        <Link className="underline underline-offset-4 hover:text-ink" href={`/report/${id}`}>
          full report with evidence
        </Link>
      </p>

      <section className="mt-8 flex flex-col gap-6 rounded-3xl border border-line bg-panel p-6 sm:flex-row sm:items-center">
        <ScoreRing score={trust.score} grade={trust.grade} size={120} />
        <div className="min-w-0">
          <span className={`inline-flex rounded-full px-3 py-1 text-sm font-semibold ${v.tone}`}>{v.label}</span>
          <p className="mt-2 text-ink">{v.text}</p>
          <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-muted">
            {trust.reasons.slice(0, 5).map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        </div>
      </section>

      <section className="mt-8 rounded-3xl border border-line bg-panel p-6">
        <h2 className="flex items-center gap-2 text-lg font-semibold text-ink">
          {att?.valid ? <BadgeCheck className="h-5 w-5 text-mint-ink" aria-hidden /> : <ShieldAlert className="h-5 w-5 text-warn" aria-hidden />}
          {att?.valid ? "Signature verified" : unsigned ? "This report is not signed" : "Signature does not verify"}
        </h2>
        {unsigned ? (
          <p className="mt-2 text-sm text-muted">
            Only reports produced through the ShipSafe agent are signed. Treat this verdict as unverified.
          </p>
        ) : att ? (
          <>
            <p className="mt-2 text-sm text-muted">
              Checked live just now by the ShipSafe API. ShipSafe&apos;s Fetch.ai agent signed this exact result (the report id,
              target, time, score, grade and every check&apos;s status) with its agent key. Changing any of it breaks the signature.
            </p>
            <ul className="mt-3 divide-y divide-line">
              <Row ok={att.digestMatchesReport} label="Digest matches the stored report" detail={att.digest} />
              <Row ok={att.signatureValid} label="Signature is valid for the signer's key" detail={att.signature} />
              <Row ok={att.signerIsShipSafe} label="Signer is the ShipSafe agent" detail={att.signer} />
            </ul>
            <div className="mt-5">
              <p className="text-sm font-medium text-ink">Check it yourself with the Fetch.ai SDK (pip install uagents):</p>
              <pre className="mt-2 overflow-x-auto rounded-xl bg-code p-4 font-mono text-xs text-code-fg">{pyCheck}</pre>
              <p className="mt-2 text-xs text-muted">
                The digest is SHA-256 of the report&apos;s canonical form, available at <code>/api/v1/report/{id}/digest</code>.
              </p>
            </div>
          </>
        ) : null}
      </section>

      {att?.valid && (
        <section className="mt-8 rounded-3xl border border-line bg-panel p-6">
          <h2 className="text-lg font-semibold text-ink">Badge for your site</h2>
          <p className="mt-2 text-sm text-muted">Shows the latest signed grade for {trust.hostname}, and &quot;not assessed&quot; when there is none.</p>
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img className="mt-4" src={api.badgeUrl(trust.hostname)} alt={`ShipSafe security grade for ${trust.hostname}`} />
          <div className="mt-4">
            <CopyText text={embed} label="Copy badge HTML" />
          </div>
        </section>
      )}
    </div>
  );
}
