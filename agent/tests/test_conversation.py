from __future__ import annotations

from typing import Any

import pytest

from shipsafe_agent.client import ApiError
from shipsafe_agent.conversation import AUTH_TTL, Conversation, detect_stack, extract_target, host_of
from shipsafe_agent.format import format_report

REPORT: dict[str, Any] = {
    "id": "11111111-1111-4111-8111-111111111111",
    "target": "https://example.com/",
    "hostname": "example.com",
    "score": 60,
    "grade": "D",
    "coverage": 100,
    "cappedByCritical": False,
    "counts": {"critical": 0, "high": 2, "medium": 3, "low": 1, "info": 0},
    "findings": [
        {"id": "HDR-HSTS", "status": "fail", "severity": "high", "title": "Missing Strict-Transport-Security",
         "evidence": "No Strict-Transport-Security header on https://example.com/", "recommendation": "Add HSTS."},
        {"id": "POL-REFERRER", "status": "warning", "severity": "low", "title": "No Referrer-Policy",
         "evidence": "Header absent", "recommendation": "Add Referrer-Policy."},
        {"id": "TLS-001", "status": "pass", "severity": "critical", "title": "Valid certificate",
         "evidence": "chain ok", "recommendation": ""},
    ],
}


class FakeApi:
    def __init__(self, *, start_error: ApiError | None = None, wait_result: dict | None = None,
                 wait_error: ApiError | None = None, analyze_error: ApiError | None = None,
                 analysis: dict | None = None, ask_result: dict | None = None):
        self.calls: list[tuple] = []
        self.start_error = start_error
        self.wait_result = wait_result or {"status": "done", "reportId": REPORT["id"]}
        self.wait_error = wait_error
        self.analyze_error = analyze_error
        self.analysis = analysis or {"source": "fallback", "summary": "Fix HSTS first.",
                                     "priorities": [{"findingId": "HDR-HSTS", "rank": 1, "reason": "high"},
                                                    {"findingId": "INVENTED-1", "rank": 2, "reason": "x"}],
                                     "stackSnippet": "headers: HSTS", "stack": "nextjs"}
        self.ask_result = ask_result or {"source": "fallback", "answer": "HDR-HSTS is failing."}

        self.diff_result: dict | None = None
        self.diff_error: ApiError | None = None

    async def start_scan(self, url, *, fresh=False, user=None):
        self.calls.append(("start", url, fresh, user))
        if self.start_error:
            raise self.start_error
        return {"scanId": REPORT["id"], "status": "queued", "deduped": False}

    async def wait(self, scan_id, *, timeout=90.0, interval=1.5):
        self.calls.append(("wait", scan_id))
        if self.wait_error:
            raise self.wait_error
        return self.wait_result

    async def scan_status(self, scan_id):
        return {"status": "running"}

    async def report(self, report_id):
        self.calls.append(("report", report_id))
        return REPORT

    async def analyze(self, report_id, stack):
        self.calls.append(("analyze", report_id, stack))
        if self.analyze_error:
            raise self.analyze_error
        return self.analysis

    async def ask(self, report_id, question, history):
        self.calls.append(("ask", report_id, question, len(history)))
        return self.ask_result

    async def digest(self, report_id):
        self.calls.append(("digest", report_id))
        return {"digest": "ab" * 32}

    async def attest(self, report_id, signer, signature):
        self.calls.append(("attest", report_id, signer, signature))
        return {"stored": True}

    async def diff(self, from_id, to_id):
        self.calls.append(("diff", from_id, to_id))
        if self.diff_error:
            raise self.diff_error
        return self.diff_result or {"hostname": "example.com", "from": from_id, "to": to_id, "scoreBefore": 60, "scoreAfter": 75,
                                    "scoreChange": 15, "gradeBefore": "D", "gradeAfter": "C", "regression": False,
                                    "fixed": [{"id": "HDR-HSTS", "title": "Missing Strict-Transport-Security", "severity": "high"}],
                                    "regressed": [], "stillFailing": [{"id": "POL-REFERRER", "title": "No Referrer-Policy", "severity": "low"}]}


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


async def run(convo: Conversation, state: dict, text: str) -> list[str]:
    out: list[str] = []

    async def send(m: str) -> None:
        out.append(m)

    await convo.handle(text, state, send)
    return out


# --- parsing -------------------------------------------------------------------------------------

@pytest.mark.parametrize("text,expected", [
    ("scan example.com please", "example.com"),
    ("https://shop.example.co.uk/path?x=1", "https://shop.example.co.uk/path?x=1"),
    ("check Example.COM.", "example.com"),
    ("is mysite.io secure?", "mysite.io"),
])
def test_extract_target(text, expected):
    assert extract_target(text) == (expected, None)


@pytest.mark.parametrize("text", ["how do I fix this in next.js?", "edit package.json", "my config.yaml", "hello there"])
def test_extract_target_ignores_non_domains(text):
    assert extract_target(text) == (None, None)


def test_ip_literal_refused():
    target, problem = extract_target("scan 10.0.0.1")
    assert target is None and "IP" in problem


def test_host_and_stack():
    assert host_of("https://A.example.com:443/x") == "a.example.com"
    assert detect_stack("built with Next.js") == "nextjs"
    assert detect_stack("we use nginx in front") == "nginx"
    assert detect_stack("nothing here") is None


# --- authorization flow --------------------------------------------------------------------------

async def test_domain_asks_for_authorization_and_does_not_scan():
    api = FakeApi()
    state: dict = {}
    out = await run(Conversation(api), state, "check example.com")
    assert "YES" in out[0] and "example.com" in out[0]
    assert not any(c[0] == "start" for c in api.calls)
    assert state["pending"]["host"] == "example.com"


async def test_yes_runs_real_scan_and_formats_report():
    api = FakeApi()
    state: dict = {}
    convo = Conversation(api, "https://shipsafe.example")
    await run(convo, state, "example.com built with next.js")
    out = await run(convo, state, "YES")
    assert ("start", "example.com", False, None) in api.calls
    assert ("analyze", REPORT["id"], "nextjs") in api.calls
    assert out[0].startswith("Authorized")
    assert "60/100 (D)" in out[-1] and "HDR-HSTS" in out[-1]
    assert "https://shipsafe.example/report/" + REPORT["id"] in out[-1]
    assert state["report_id"] == REPORT["id"] and "pending" not in state and "scanning" not in state


ADDR = "@agent1qt0tze9y0xd7ljt4lezzrvulju44nxt8llw8xlcsukk4wsx4q92rupwclpm"


async def test_asi_one_mention_shape_authorizes():
    # Exact shape ASI:One forwarded on 2026-12-16: the @mention travels with the text.
    api = FakeApi()
    state: dict = {}
    convo = Conversation(api)
    await run(convo, state, f"{ADDR} check example.com")
    assert state["pending"]["host"] == "example.com"
    await run(convo, state, f"{ADDR} YES")
    assert ("start", "example.com", False, None) in api.calls


async def test_mention_only_no_cancels_and_email_untouched():
    from shipsafe_agent.conversation import strip_mentions
    assert strip_mentions("@shipsafe-agent  no") == "no"
    assert strip_mentions("mail admin@example.com") == "mail admin@example.com"


async def test_no_cancels():
    api = FakeApi()
    state: dict = {}
    convo = Conversation(api)
    await run(convo, state, "example.com")
    out = await run(convo, state, "no")
    assert "Cancelled" in out[0] and "pending" not in state
    assert not any(c[0] == "start" for c in api.calls)


async def test_unclear_reply_reprompts():
    state: dict = {}
    convo = Conversation(FakeApi())
    await run(convo, state, "example.com")
    out = await run(convo, state, "maybe later")
    assert "YES" in out[0] and "pending" in state


async def test_authorization_expires():
    clock = Clock()
    api = FakeApi()
    state: dict = {}
    convo = Conversation(api, now=clock)
    await run(convo, state, "example.com")
    clock.t += AUTH_TTL + 1
    await run(convo, state, "yes")
    assert not any(c[0] == "start" for c in api.calls)


async def test_new_domain_replaces_pending():
    api = FakeApi()
    state: dict = {}
    convo = Conversation(api)
    await run(convo, state, "example.com")
    await run(convo, state, "actually check example.org")
    await run(convo, state, "yes")
    assert ("start", "example.org", False, None) in api.calls


# --- errors --------------------------------------------------------------------------------------

@pytest.mark.parametrize("code,needle", [
    ("blocked_address", "private"),
    ("invalid_url", "doesn't look"),
    ("unreachable", "unreachable"),
    ("rate_limited", "wait a minute"),
    ("busy", "busy"),
])
async def test_start_errors_have_plain_replies(code, needle):
    state: dict = {}
    convo = Conversation(FakeApi(start_error=ApiError(code, "x")))
    await run(convo, state, "example.com")
    out = await run(convo, state, "yes")
    assert needle in out[-1]
    assert "report_id" not in state


async def test_scan_failure_reports_no_result():
    state: dict = {}
    api = FakeApi(wait_result={"status": "failed", "error": {"code": "dns_failure", "message": "x"}})
    convo = Conversation(api)
    await run(convo, state, "example.com")
    out = await run(convo, state, "yes")
    assert "resolve" in out[-1] and "report_id" not in state and "scanning" not in state


async def test_timeout_claims_no_result():
    state: dict = {}
    convo = Conversation(FakeApi(wait_error=ApiError("timeout", "slow")), "https://w.example")
    await run(convo, state, "example.com")
    out = await run(convo, state, "yes")
    assert "No result yet" in out[-1] and "Score" not in out[-1]


async def test_ai_down_report_still_stands():
    state: dict = {}
    convo = Conversation(FakeApi(analyze_error=ApiError("unreachable", "x")))
    await run(convo, state, "example.com")
    out = await run(convo, state, "yes")
    assert "60/100" in out[-1] and "Nebius" not in out[-1]


async def test_scan_in_progress_reply():
    state = {"scanning": {"host": "example.com", "scan_id": "x", "at": 1000.0}}
    out = await run(Conversation(FakeApi(), now=Clock()), state, "example.com")
    assert "still running" in out[0]


def test_duplicate_message_ids():
    state: dict = {}
    assert Conversation.seen(state, "a") is False
    assert Conversation.seen(state, "a") is True
    for i in range(60):
        Conversation.seen(state, str(i))
    assert len(state["seen"]) == 50


# --- follow-ups ----------------------------------------------------------------------------------

async def test_question_after_report_goes_to_ask_with_fallback_label():
    api = FakeApi()
    state = {"report_id": REPORT["id"]}
    out = await run(Conversation(api), state, "how do I fix the CSP in next.js?")
    assert api.calls[-1][0] == "ask"
    assert "AI analyst unavailable" in out[0]
    assert len(state["history"]) == 2


async def test_nebius_answer_not_labelled_fallback():
    state = {"report_id": REPORT["id"]}
    out = await run(Conversation(FakeApi(ask_result={"source": "nebius", "answer": "Add HSTS."})), state, "what first?")
    assert out == ["Add HSTS."]


def test_web_url_gets_scheme():
    from shipsafe_agent.config import with_scheme
    assert with_scheme("ship-safe.netlify.app/") == "https://ship-safe.netlify.app"
    assert with_scheme("https://x.example") == "https://x.example"
    assert with_scheme("") == ""


async def test_greeting_gives_intro():
    out = await run(Conversation(FakeApi()), {}, "hi")
    assert "ShipSafe" in out[0]


# --- formatting ----------------------------------------------------------------------------------

def test_format_only_known_ids_and_labels_source():
    text = format_report(REPORT, {"source": "nebius", "model": "m", "summary": "s",
                                  "priorities": [{"findingId": "INVENTED-1", "rank": 1, "reason": "r"}]})
    assert "INVENTED-1" not in text
    assert "Nebius Token Factory, m" in text
    assert "TLS-001" not in text  # passed checks are not listed as issues
    fb = format_report(REPORT, {"source": "fallback", "summary": "s", "priorities": []})
    assert "Nebius" not in fb and "AI analyst unavailable" in fb
