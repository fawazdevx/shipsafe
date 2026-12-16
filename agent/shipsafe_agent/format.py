"""Turn API reports into chat replies. Everything shown comes from the report or the analysis; nothing is invented here."""

from __future__ import annotations

from typing import Any

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
STATUS_ORDER = {"fail": 0, "warning": 1}
MAX_ISSUES = 5
MAX_SNIPPET = 1500


def _clip(s: str, n: int) -> str:
    s = " ".join(str(s).split())
    return s if len(s) <= n else s[: n - 1] + "…"


def issues(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Failed and warning findings, worst first."""
    out = [f for f in report.get("findings", []) if f.get("status") in STATUS_ORDER]
    out.sort(key=lambda f: (STATUS_ORDER[f["status"]], SEVERITY_ORDER.get(f.get("severity", "info"), 9)))
    return out


def report_link(web_url: str, report_id: str) -> str | None:
    return f"{web_url}/report/{report_id}" if web_url else None


def format_report(report: dict[str, Any], analysis: dict[str, Any] | None, web_url: str = "") -> str:
    host = report.get("hostname") or report.get("target", "the site")
    score = report.get("score")
    grade = report.get("grade", "?")
    lines = [f"**ShipSafe assessment: {host}**", ""]
    score_txt = f"{score}/100" if score is not None else "no score"
    head = f"Score **{score_txt} ({grade})** · coverage {report.get('coverage', 0)}%"
    if report.get("cappedByCritical"):
        head += " · capped at 40 because a critical check failed"
    lines.append(head)
    counts = report.get("counts", {})
    sev = [f"{counts.get(s, 0)} {s}" for s in ("critical", "high", "medium", "low")]
    lines.append("Issues: " + " · ".join(sev))

    found = issues(report)
    lines.append("")
    if not found:
        lines.append("No failed or warning checks. Every assessed check passed.")
    else:
        lines.append("**Top issues**")
        for i, f in enumerate(found[:MAX_ISSUES], 1):
            tag = f.get("severity", "info").upper()
            state = "" if f["status"] == "fail" else " (warning)"
            lines.append(f"{i}. [{tag}] {f.get('title')}{state} — `{f.get('id')}`")
            lines.append(f"   Evidence: {_clip(f.get('evidence', ''), 220)}")
            lines.append(f"   Fix: {_clip(f.get('recommendation', ''), 220)}")
        if len(found) > MAX_ISSUES:
            lines.append(f"…and {len(found) - MAX_ISSUES} more in the full report.")

    if analysis:
        lines.append("")
        if analysis.get("source") == "nebius":
            lines.append(f"**AI analyst** (Nebius Token Factory, {analysis.get('model', 'open model')})")
        else:
            lines.append("**Fix plan** (AI analyst unavailable; deterministic fixes from the scanner)")
        if analysis.get("summary"):
            lines.append(_clip(analysis["summary"], 700))
        known = {f.get("id") for f in report.get("findings", [])}
        prio = [p for p in analysis.get("priorities", []) if p.get("findingId") in known]
        prio.sort(key=lambda p: p.get("rank", 99))
        for p in prio[:3]:
            lines.append(f"- `{p['findingId']}`: {_clip(p.get('reason', ''), 200)}")
        snippet = analysis.get("stackSnippet")
        if snippet:
            label = analysis.get("stack") or "your stack"
            body = snippet if len(snippet) <= MAX_SNIPPET else snippet[:MAX_SNIPPET] + "\n# …truncated, see the full report"
            lines += ["", f"Config for {label}:", "```", body, "```"]

    link = report_link(web_url, report.get("id", ""))
    lines.append("")
    if link:
        lines.append(f"Full report: {link}")
    lines.append(f"Report id: `{report.get('id')}`")
    lines.append("Passive configuration check only: no exploit testing, not a penetration test.")
    lines.append("Ask me a follow-up, for example \"how do I fix the CSP?\", or send another domain.")
    return "\n".join(lines)
