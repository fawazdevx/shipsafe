import type { Severity, Status } from "@/lib/api";

export const SEV_STYLE: Record<Severity, string> = {
  critical: "bg-rose-100 text-rose-800 ring-rose-300",
  high: "bg-coral-soft text-coral ring-coral-bright/50",
  medium: "bg-amber-100 text-amber-900 ring-amber-300",
  low: "bg-sky text-sky-ink ring-sky-ink/25",
  info: "bg-panel-2 text-muted ring-line-2",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`inline-flex items-center rounded-md px-2 py-0.5 text-xs font-medium capitalize ring-1 ring-inset ${SEV_STYLE[severity]}`}>
      {severity}
    </span>
  );
}

const STATUS_STYLE: Record<Status, [string, string]> = {
  pass: ["Passed", "text-mint-ink"],
  fail: ["Failed", "text-rose-700"],
  warning: ["Warning", "text-amber-800"],
  not_assessed: ["Not assessed", "text-dim"],
  not_applicable: ["Not applicable", "text-dim"],
};

export function StatusLabel({ status }: { status: Status }) {
  const [label, cls] = STATUS_STYLE[status];
  return <span className={`text-xs font-medium ${cls}`}>{label}</span>;
}

/** Grade colours chosen to keep at least 4.5:1 contrast on white. */
export function gradeColor(grade: string): string {
  if (grade === "A") return "#1d6f4d";
  if (grade === "B") return "#3f6212";
  if (grade === "C") return "#92400e";
  if (grade === "D") return "#ad3922";
  if (grade === "F") return "#be123c";
  return "#5b6f68";
}

export function ScoreRing({ score, grade, size = 132, progress }: { score: number | null; grade: string; size?: number; progress?: number }) {
  const r = 52;
  const c = 2 * Math.PI * r;
  const pct = score === null ? 0 : Math.max(0, Math.min(100, score)) / 100;
  const p = progress === undefined ? 1 : Math.max(0, Math.min(1, progress));
  const shown = score === null ? null : Math.round(score * p);
  const color = gradeColor(grade);
  return (
    <div className="relative shrink-0" style={{ width: size, height: size }} role="img" aria-label={`Security score ${score ?? "not available"} out of 100, grade ${grade}`}>
      <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90">
        <circle cx="60" cy="60" r={r} fill="none" stroke="#e7e0d1" strokeWidth="10" />
        <circle cx="60" cy="60" r={r} fill="none" stroke={color} strokeWidth="10" strokeLinecap="round" strokeDasharray={`${c * pct * p} ${c}`} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="font-semibold tabular-nums" style={{ fontSize: size * 0.24 }}>{shown ?? "—"}</span>
        <span className="text-xs font-medium" style={{ color, opacity: p >= 1 ? 1 : 0.35 }}>
          {grade === "Incomplete" ? "Incomplete" : `Grade ${grade}`}
        </span>
      </div>
    </div>
  );
}
