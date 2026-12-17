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


def verify_link(web_url: str, report_id: str) -> str | None:
    return f"{web_url}/verify/{report_id}" if web_url else None


VERDICT_LABEL = {
    "go": "✅ **GO**",
    "caution": "⚠️ **CAUTION**",
    "stop": "🛑 **STOP**",
    "unknown": "❔ **UNKNOWN**",
}
VERDICT_MEANING = {
    "go": "No failed critical, high or medium security checks.",
    "caution": "Some weak spots. Fine to browse; think twice before entering payment or personal details.",
    "stop": "A serious security problem. I wouldn't enter payment or personal details here.",
    "unknown": "I couldn't assess it, so this is no evidence either way. It is not a pass.",
}


def format_trust(host: str, r: Any) -> str:
    """The chat form of a TrustCheck answer. r is a TrustCheckResponse (or anything with its fields)."""
    verdict = r.verdict if r.verdict in VERDICT_LABEL else "unknown"
    score = f" · {r.score}/100 ({r.grade})" if r.score is not None and r.grade else ""
    lines = [f"**ShipSafe trust check: {host}** → {VERDICT_LABEL[verdict]}{score}", "", VERDICT_MEANING[verdict]]
    if r.reasons:
        lines += ["", "Why:"] + [f"- {x}" for x in r.reasons[:5]]
    lines += ["", "This checks the site's security setup (HTTPS, certificate, headers, cookies, third-party scripts). "
              "It can't tell you whether the seller is honest or the goods are real."]
    if r.signature and r.verify_url:
        lines += ["", f"Signed with ShipSafe's Fetch.ai agent key. Verify it: {r.verify_url}"]
    elif r.signature:
        lines += ["", f"Signed with ShipSafe's Fetch.ai agent key ({r.signer})."]
    if verdict != "unknown":
        lines += ["", f"Own **{host}**? Say `check {host}` for the full report and fixes."]
    return "\n".join(lines)


def signed_line(web_url: str, report_id: str, signer: str) -> str:
    link = verify_link(web_url, report_id)
    where = f" Verify it: {link}" if link else f" Signer: `{signer}`"
    return f"Signed with ShipSafe's Fetch.ai agent key.{where}"


def format_report(report: dict[str, Any], analysis: dict[str, Any] | None, web_url: str = "", signer: str | None = None) -> str:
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
    if signer:
        lines.append(signed_line(web_url, report.get("id", ""), signer))
    lines.append("Passive configuration check only: no exploit testing, not a penetration test.")
    lines.append("Ask me a follow-up, say **rescan** after you fix something, or **watch** to have me check this site daily.")
    return "\n".join(lines)


def _items(items: list[dict[str, Any]], limit: int = 6) -> list[str]:
    out = [f"- [{i.get('severity', 'info').upper()}] {i.get('title')} — `{i.get('id')}`" for i in items[:limit]]
    if len(items) > limit:
        out.append(f"- …and {len(items) - limit} more")
    return out


def format_diff(diff: dict[str, Any], web_url: str = "", heading: str | None = None) -> str:
    """Before/after of two real reports. Every line comes from the API's deterministic diff."""
    host = diff.get("hostname", "the site")
    before, after, change = diff.get("scoreBefore"), diff.get("scoreAfter"), diff.get("scoreChange")
    lines = [heading or f"**What changed on {host}**", ""]
    if change is None:
        lines.append(f"Grade {diff.get('gradeBefore')} → {diff.get('gradeAfter')}")
    else:
        sign = "+" if change > 0 else ""
        lines.append(f"Score {before} → **{after}** ({sign}{change}) · grade {diff.get('gradeBefore')} → **{diff.get('gradeAfter')}**")
    fixed, regressed, still = diff.get("fixed", []), diff.get("regressed", []), diff.get("stillFailing", [])
    if fixed:
        lines += ["", f"**Fixed ({len(fixed)})**"] + _items(fixed)
    if regressed:
        lines += ["", f"**Got worse ({len(regressed)})**"] + _items(regressed)
    if still:
        lines += ["", f"**Still open ({len(still)})**"] + _items(still)
    if not (fixed or regressed or still):
        lines += ["", "No check changed state."]
    link = report_link(web_url, diff.get("to", ""))
    if link:
        lines += ["", f"New report: {link}"]
    return "\n".join(lines)
