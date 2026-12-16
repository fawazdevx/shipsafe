"""The conversation state machine, kept free of uAgents so it can be tested directly.

Rigid moves: a scan starts only from the `pending` state after an explicit YES that names no other domain;
a pending authorization expires after AUTH_TTL seconds; one scan per sender at a time.
"""

from __future__ import annotations

import ipaddress
import re
import time
from typing import Any, Awaitable, Callable, Protocol

from .client import ApiError
from .format import format_report

AUTH_TTL = 600
SCAN_TIMEOUT = 90.0
SEEN_LIMIT = 50
HISTORY_LIMIT = 6

Send = Callable[[str], Awaitable[None]]

# Words that look like hostnames but are file names or tech names.
NOT_TLDS = {"js", "ts", "jsx", "tsx", "json", "txt", "html", "htm", "css", "scss", "yml", "yaml", "toml", "lock", "env", "log", "md"}
STACK_WORDS = {
    "nextjs": ("next.js", "nextjs", "next js"),
    "nestjs": ("nestjs", "nest.js"),
    "express": ("express",),
    "fastapi": ("fastapi",),
    "nginx": ("nginx",),
    "vercel": ("vercel",),
    "react": ("react",),
    "node": ("node.js", "nodejs", "node"),
}
YES = {"yes", "y", "yes.", "yes!", "i authorize", "authorized", "i am authorized", "i'm authorized", "confirm", "confirmed", "yes i am authorized", "yes, i am authorized", "yes i authorize", "yes, i authorize", "yes i own it", "yes, i own it"}
NO = {"no", "n", "no.", "cancel", "stop", "abort", "nevermind", "never mind"}
GREETING = {"hi", "hello", "hey", "help", "start", "what can you do", "what can you do?", "who are you", "who are you?"}
SCAN_INTENT = re.compile(r"\b(scan|check|assess|audit|test|analy[sz]e|review|look at)\b", re.I)
URL_RE = re.compile(r"https?://[^\s<>\"'`)]+", re.I)
HOST_RE = re.compile(r"(?<![\w@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62})(?::(\d+))?(/[^\s<>\"'`)]*)?", re.I)
IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

INTRO = (
    "Hi, I'm **ShipSafe**. I run a passive security configuration check on a website you own: HTTPS, the TLS "
    "certificate, security headers, cookie flags, information disclosure and redirects. Every finding comes from a "
    "real check with the evidence it saw, and I give you copy-paste fixes for your stack.\n\n"
    "Send me a domain, for example `example.com`. I'll ask you to confirm you're authorized to assess it before I start."
)


class Api(Protocol):
    async def start_scan(self, url: str) -> dict[str, Any]: ...
    async def wait(self, scan_id: str, *, timeout: float = ..., interval: float = ...) -> dict[str, Any]: ...
    async def scan_status(self, scan_id: str) -> dict[str, Any]: ...
    async def report(self, report_id: str) -> dict[str, Any]: ...
    async def analyze(self, report_id: str, stack: str | None) -> dict[str, Any]: ...
    async def ask(self, report_id: str, question: str, history: list[dict[str, str]]) -> dict[str, Any]: ...


def extract_target(text: str) -> tuple[str | None, str | None]:
    """Return (target, problem). target is a URL or hostname to send to the API; problem is a reply when it's unusable."""
    m = URL_RE.search(text)
    if m:
        return m.group(0).rstrip(".,;:!?"), None
    if IPV4_RE.search(text):
        for tok in IPV4_RE.findall(text):
            try:
                ipaddress.ip_address(tok)
                return None, "I only assess websites by domain name, not IP addresses. Send the site's domain, for example `example.com`."
            except ValueError:
                continue
    for m in HOST_RE.finditer(text):
        host = m.group(1).lower().rstrip(".")
        tld = host.rsplit(".", 1)[-1]
        if tld in NOT_TLDS or tld.isdigit():
            continue
        port = m.group(2)
        path = m.group(3) or ""
        return (f"{host}:{port}{path}" if port else f"{host}{path}"), None
    return None, None


def host_of(target: str) -> str:
    t = re.sub(r"^https?://", "", target, flags=re.I)
    return re.split(r"[/:?#]", t, maxsplit=1)[0].lower()


def detect_stack(text: str) -> str | None:
    low = f" {text.lower()} "
    for stack, words in STACK_WORDS.items():
        for w in words:
            if re.search(rf"(?<![\w.]){re.escape(w)}(?![\w])", low):
                return stack
    return None


MENTION_RE = re.compile(r"(?:^|(?<=\s))@[\w.-]+")


def strip_mentions(text: str) -> str:
    """Remove @handle / @agent1… mentions. An email address (no space before @) is left alone."""
    return " ".join(MENTION_RE.sub(" ", text).split())


def _norm(text: str) -> str:
    return " ".join(text.lower().split()).strip()


ERROR_REPLIES = {
    "invalid_url": "That doesn't look like a website address I can assess. Send a public domain like `example.com` (http or https, ports 80/443 only).",
    "blocked_address": "I can't assess that address: it resolves to a private, local or reserved network. ShipSafe only assesses public websites.",
    "blocked_port": "I only assess websites on the standard ports 80 and 443.",
    "dns_failure": "I couldn't resolve that domain. Check the spelling and that the site is live.",
    "rate_limited": "Too many assessments in a short time. Please wait a minute and try again.",
    "busy": "ShipSafe is busy right now. Please try again in a minute.",
    "timeout": "The assessment is taking longer than expected.",
    "unreachable": "The ShipSafe scanner is unreachable right now, so I can't run the assessment. Please try again shortly.",
}


def error_reply(e: ApiError) -> str:
    return ERROR_REPLIES.get(e.code) or f"The assessment could not run: {e.message}"


class Conversation:
    """Handles one incoming text for one sender. `state` is a plain dict persisted by the caller."""

    def __init__(self, api: Api, web_url: str = "", *, now: Callable[[], float] = time.time, scan_timeout: float = SCAN_TIMEOUT):
        self.api = api
        self.web_url = web_url
        self.now = now
        self.scan_timeout = scan_timeout

    @staticmethod
    def seen(state: dict[str, Any], msg_id: str) -> bool:
        """True if this message id was handled before (duplicate delivery). Records it otherwise."""
        ids: list[str] = state.setdefault("seen", [])
        if msg_id in ids:
            return True
        ids.append(msg_id)
        del ids[:-SEEN_LIMIT]
        return False

    async def handle(self, text: str, state: dict[str, Any], send: Send) -> None:
        # ASI:One forwards the user's @mention with the text ("@agent1q… YES"); mentions are addressing, not content.
        t = strip_mentions(text)
        low = _norm(t)
        stack = detect_stack(t)
        if stack:
            state["stack"] = stack

        if not t or low in GREETING:
            await send(INTRO)
            return

        scanning = state.get("scanning")
        if scanning:
            if self.now() - scanning.get("at", 0) < self.scan_timeout + 30:
                await send(f"The assessment of **{scanning['host']}** is still running. I'll send the results here as soon as it finishes.")
                return
            state.pop("scanning", None)  # stale marker from a crash

        pending = state.get("pending")
        if pending and self.now() - pending.get("at", 0) > AUTH_TTL:
            state.pop("pending", None)
            pending = None

        target, problem = extract_target(t)

        if pending:
            if low in YES or (low.startswith("yes") and not target):
                state.pop("pending", None)
                await self._scan(pending["target"], state, send)
                return
            if low in NO:
                state.pop("pending", None)
                await send(f"Cancelled. I won't assess {pending['host']}.")
                return
            if not target and not problem:
                await send(f"Reply **YES** to confirm you own **{pending['host']}** or are authorized to assess it, or **NO** to cancel.")
                return

        if problem:
            await send(problem)
            return

        if target and (not state.get("report_id") or SCAN_INTENT.search(t) or len(t.split()) <= 2 or URL_RE.search(t)):
            host = host_of(target)
            state["pending"] = {"target": target, "host": host, "at": self.now()}
            await send(
                f"I can run a passive security configuration assessment of **{host}**: HTTPS, the TLS certificate, "
                "security headers, cookies, information disclosure and redirects. It sends a handful of normal GET "
                "requests and never tests for exploits.\n\n"
                f"Only assess sites you own or are authorized to test. Reply **YES** to confirm you're authorized to assess "
                f"**{host}**, or **NO** to cancel."
            )
            return

        if low in ("status", "progress"):
            await send("No assessment is running. Send me a domain to start one.")
            return

        if state.get("report_id"):
            await self._ask(t, state, send)
            return

        await send("Send me the domain of a website you own, for example `example.com`, and I'll check its security configuration.")

    async def _scan(self, target: str, state: dict[str, Any], send: Send) -> None:
        host = host_of(target)
        try:
            started = await self.api.start_scan(target)
        except ApiError as e:
            await send(error_reply(e))
            return
        scan_id = started.get("scanId")
        if not scan_id:
            await send("The assessment could not start: the API returned no scan id.")
            return
        state["scanning"] = {"host": host, "scan_id": scan_id, "at": self.now()}
        reused = " (reusing an assessment of the same site from the last minute)" if started.get("deduped") else ""
        await send(f"Authorized. Assessing **{host}** now{reused}. This usually takes a few seconds.")
        try:
            st = await self.api.wait(scan_id, timeout=self.scan_timeout)
            if st.get("status") == "failed":
                err = st.get("error") or {}
                await send(error_reply(ApiError(str(err.get("code", "scan_failed")), str(err.get("message", "The scan failed.")))))
                return
            report = await self.api.report(st.get("reportId") or scan_id)
        except ApiError as e:
            msg = error_reply(e)
            if e.code == "timeout":
                link = f" You can check it later at {self.web_url}/report/{scan_id}." if self.web_url else ""
                msg += f" No result yet, so I'm not reporting anything for {host}.{link}"
            await send(msg)
            return
        finally:
            state.pop("scanning", None)

        analysis: dict[str, Any] | None
        try:
            analysis = await self.api.analyze(report["id"], state.get("stack"))
        except ApiError:
            analysis = None  # the report stands without the analyst
        state["report_id"] = report["id"]
        state["report_host"] = host
        state["history"] = []
        await send(format_report(report, analysis, self.web_url))

    async def _ask(self, question: str, state: dict[str, Any], send: Send) -> None:
        history: list[dict[str, str]] = state.get("history", [])
        try:
            res = await self.api.ask(state["report_id"], question, history[-HISTORY_LIMIT:])
        except ApiError as e:
            if e.code == "not_found":
                state.pop("report_id", None)
                await send("I no longer have that report. Send the domain again to run a fresh assessment.")
            else:
                await send(error_reply(e))
            return
        answer = str(res.get("answer", "")).strip() or "I don't have an answer for that from this report."
        if res.get("source") != "nebius":
            answer += "\n\n_(AI analyst unavailable: this answer lists the scanner's real findings without AI explanation.)_"
        history += [{"role": "user", "content": question[:1000]}, {"role": "assistant", "content": answer[:2000]}]
        state["history"] = history[-HISTORY_LIMIT:]
        await send(answer)
