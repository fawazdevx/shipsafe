import type { Severity, Status } from "@/lib/api";

export const SEV_STYLE: Record<Severity, string> = {
  critical: "bg-rose-500/15 text-rose-300 ring-rose-400/30",
  high: "bg-orange-500/15 text-orange-300 ring-orange-400/30",
  medium: "bg-amber-400/15 text-amber-200 ring-amber-300/30",
  low: "bg-sky-400/10 text-sky-200 ring-sky-300/25",
  info: "bg-slate-400/10 text-slate-300 ring-slate-300/20",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`inline-flex items-center rounded-md px-2 py-0.5 text-xs font-medium capitalize ring-1 ring-inset ${SEV_STYLE[severity]}`}>
      {severity}
    </span>
  );
}

const STATUS_STYLE: Record<Status, [string, string]> = {
  pass: ["Passed", "text-emerald-300"],
  fail: ["Failed", "text-rose-300"],
  warning: ["Warning", "text-amber-200"],
  not_assessed: ["Not assessed", "text-slate-400"],
  not_applicable: ["Not applicable", "text-slate-500"],
};

export function StatusLabel({ status }: { status: Status }) {
  const [label, cls] = STATUS_STYLE[status];
  return <span className={`text-xs font-medium ${cls}`}>{label}</span>;
}

export function gradeColor(grade: string): string {
  if (grade === "A") return "#34d399";
  if (grade === "B") return "#a3e635";
  if (grade === "C") return "#facc15";
  if (grade === "D") return "#fb923c";
  if (grade === "F") return "#fb7185";
  return "#94a3c4";
}

export function ScoreRing({ score, grade, size = 132 }: { score: number | null; grade: string; size?: number }) {
  const r = 52;
  const c = 2 * Math.PI * r;
  const pct = score === null ? 0 : Math.max(0, Math.min(100, score)) / 100;
  const color = gradeColor(grade);
  return (
    <div className="relative" style={{ width: size, height: size }} role="img" aria-label={`Security score ${score ?? "not available"} out of 100, grade ${grade}`}>
      <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90">
        <circle cx="60" cy="60" r={r} fill="none" stroke="#1e2a4a" strokeWidth="10" />
        <circle cx="60" cy="60" r={r} fill="none" stroke={color} strokeWidth="10" strokeLinecap="round" strokeDasharray={`${c * pct} ${c}`} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-3xl font-semibold tabular-nums">{score ?? "—"}</span>
        <span className="text-xs font-medium" style={{ color }}>
          {grade === "Incomplete" ? "Incomplete" : `Grade ${grade}`}
        </span>
      </div>
    </div>
  );
}
