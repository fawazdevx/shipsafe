import type { Severity, Status } from "@/lib/api";

export const SEV_STYLE: Record<Severity, string> = {
  critical: "bg-danger-bg text-danger ring-danger-line",
  high: "bg-coral-soft text-coral ring-coral-bright/50",
  medium: "bg-warn-bg text-warn ring-warn-line",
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
  fail: ["Failed", "text-danger"],
  warning: ["Warning", "text-warn"],
  not_assessed: ["Not assessed", "text-dim"],
  not_applicable: ["Not applicable", "text-dim"],
};

export function StatusLabel({ status }: { status: Status }) {
  const [label, cls] = STATUS_STYLE[status];
  return <span className={`text-xs font-medium ${cls}`}>{label}</span>;
}

/** Grade colours are theme variables (globals.css), each checked for 4.5:1 contrast on its theme. */
export function gradeColor(grade: string): string {
  if (grade === "A") return "var(--grade-a)";
  if (grade === "B") return "var(--grade-b)";
  if (grade === "C") return "var(--grade-c)";
  if (grade === "D") return "var(--grade-d)";
  if (grade === "F") return "var(--grade-f)";
  return "var(--grade-none)";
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
        <circle cx="60" cy="60" r={r} fill="none" stroke="var(--c-line)" strokeWidth="10" />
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
