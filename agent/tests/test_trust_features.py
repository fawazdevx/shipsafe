"""Rescan + diff (ISC-44), watch (ISC-45, ISC-46), report signing (ISC-41) and the failed-scan status fix."""

from __future__ import annotations

from shipsafe_agent.client import ApiError
from shipsafe_agent.conversation import MIN_WATCH_INTERVAL, Conversation
from shipsafe_agent.trust import trust_check

from tests.test_conversation import REPORT, Clock, FakeApi, run

ADDR = "agent1qtestsigner"


def signer(digest: str) -> tuple[str, str]:
    assert len(digest) == 64
    return ADDR, "sig1test"


async def scanned(convo: Conversation, state: dict) -> list[str]:
    await run(convo, state, "check example.com")
    return await run(convo, state, "YES")


# --- the failed-scan status the API really returns --------------------------------------------------

async def test_failed_scan_reports_the_real_reason_at_once():
    # The API marks a failed job "error" (not "failed"); it used to wait out the timeout and say "timeout".
    api = FakeApi(wait_result={"status": "error", "error": {"code": "dns_failure", "message": "ENOTFOUND"}})
    out = await scanned(Conversation(api), {})
    assert "couldn't resolve" in out[-1]
    assert not any(c[0] == "report" for c in api.calls)


# --- signing -----------------------------------------------------------------------------------------

async def test_report_is_signed_and_says_so():
    api = FakeApi()
    out = await scanned(Conversation(api, "https://ship-safe.netlify.app", signer=signer), {})
    assert ("attest", REPORT["id"], ADDR, "sig1test") in api.calls
    assert "Signed with ShipSafe's Fetch.ai agent key" in out[-1]
    assert f"https://ship-safe.netlify.app/verify/{REPORT['id']}" in out[-1]


async def test_no_signature_claim_without_a_stored_signature():
    def broken(_d: str) -> tuple[str, str]:
        raise RuntimeError("no key")

    for s in (None, broken):
        out = await scanned(Conversation(FakeApi(), signer=s), {})
        assert "Signed" not in out[-1]


# --- rescan and diff ---------------------------------------------------------------------------------

async def test_i_fixed_it_runs_a_fresh_scan_and_shows_the_diff():
    api = FakeApi()
    convo = Conversation(api, signer=signer)
    state: dict = {}
    await scanned(convo, state)
    out = await run(convo, state, "ok I fixed it, check again")
    starts = [c for c in api.calls if c[0] == "start"]
    assert starts[-1][2] is True  # fresh
    assert ("diff", REPORT["id"], REPORT["id"]) in api.calls
    assert "Rescan of example.com" in out[-1]
    assert "Score 60 → **75** (+15)" in out[-1]
    assert "**Fixed (1)**" in out[-1] and "HDR-HSTS" in out[-1]
    assert "Signed" in out[-1]


async def test_rescan_without_a_previous_report_does_not_scan():
    api = FakeApi()
    out = await run(Conversation(api), {}, "rescan")
    assert not any(c[0] == "start" for c in api.calls)
    assert out


async def test_rescan_of_another_domain_asks_for_authorization_first():
    api = FakeApi()
    convo = Conversation(api)
    state: dict = {}
    await scanned(convo, state)
    out = await run(convo, state, "rescan other.example")
    assert "Reply **YES**" in out[-1]
    assert len([c for c in api.calls if c[0] == "start"]) == 1


# --- watch -------------------------------------------------------------------------------------------

async def test_watch_needs_authorization_then_scans_and_watches():
    api = FakeApi()
    convo = Conversation(api)
    state: dict = {}
    out = await run(convo, state, "watch example.com")
    assert "Reply **YES**" in out[-1]
    assert not any(c[0] == "start" for c in api.calls)
    out = await run(convo, state, "yes")
    assert any(c[0] == "start" for c in api.calls)
    assert out[-1].startswith("Watching **example.com**")
    assert state["watches"][0]["baseline"] == REPORT["id"]


async def test_watch_after_an_authorized_scan_needs_no_new_scan():
    api = FakeApi()
    convo = Conversation(api)
    state: dict = {}
    await scanned(convo, state)
    n = len(api.calls)
    out = await run(convo, state, "watch it")
    assert out[-1].startswith("Watching **example.com**")
    assert len(api.calls) == n


async def test_at_most_three_watches_and_stop_watching():
    api = FakeApi()
    convo = Conversation(api)
    state: dict = {"authorized": ["a.example", "b.example", "c.example", "d.example"]}
    for h in ("a.example", "b.example", "c.example"):
        await run(convo, state, f"watch {h}")
    out = await run(convo, state, "watch d.example")
    assert "already have 3 watched sites" in out[-1]
    assert [w["host"] for w in state["watches"]] == ["a.example", "b.example", "c.example"]
    out = await run(convo, state, "stop watching b.example")
    assert out[-1] == "Stopped watching **b.example**."
    out = await run(convo, state, "my watches")
    assert "a.example" in out[-1] and "b.example" not in out[-1]


async def test_watch_alerts_only_when_it_got_worse():
    clock = Clock()
    api = FakeApi()
    convo = Conversation(api, now=clock, signer=signer)
    watch = {"target": "example.com", "host": "example.com", "baseline": "old-id", "added": clock.t, "last": clock.t}
    assert not convo.due(watch)
    clock.t += 24 * 3600
    assert convo.due(watch)

    assert await convo.check_watch(watch) is None  # the fake diff improved
    assert watch["baseline"] == REPORT["id"] and watch["last"] == clock.t

    api.diff_result = {"hostname": "example.com", "from": "a", "to": "b", "scoreBefore": 95, "scoreAfter": 70, "scoreChange": -25,
                       "gradeBefore": "A", "gradeAfter": "C", "regression": True, "fixed": [], "stillFailing": [],
                       "regressed": [{"id": "HDR-CSP", "title": "Content-Security-Policy is missing", "severity": "medium"}]}
    alert = await convo.check_watch(watch)
    assert alert and "example.com got worse" in alert
    assert "Score 95 → **70** (-25)" in alert and "HDR-CSP" in alert
    assert "Signed" in alert


async def test_watch_stays_quiet_when_the_check_itself_fails():
    api = FakeApi(wait_result={"status": "error", "error": {"code": "scan_failed"}})
    convo = Conversation(api)
    assert await convo.check_watch({"target": "example.com", "host": "example.com", "baseline": "x", "added": 0}) is None
    api = FakeApi(start_error=ApiError("unreachable", "down"))
    assert await Conversation(api).check_watch({"target": "example.com", "host": "example.com", "baseline": "x", "added": 0}) is None


async def test_missing_baseline_resets_quietly():
    api = FakeApi()
    api.diff_error = ApiError("not_found", "Report not found.", 404)
    w = {"target": "example.com", "host": "example.com", "baseline": "gone", "added": 0}
    assert await Conversation(api).check_watch(w) is None
    assert w["baseline"] == REPORT["id"]


def test_watch_interval_never_under_an_hour():
    assert Conversation(FakeApi(), watch_interval=60).watch_interval == MIN_WATCH_INTERVAL


# --- TrustCheck protocol (ISC-37) ----------------------------------------------------------------------


class FakeTrustApi:
    def __init__(self, payload: dict | None = None, error: ApiError | None = None):
        self.payload = payload
        self.error = error
        self.attested: list[tuple] = []

    async def trust(self, url, *, user=None):
        if self.error:
            raise self.error
        return self.payload

    async def attest(self, report_id, signer, signature):
        self.attested.append((report_id, signer, signature))
        return {"stored": True}


PAYLOAD = {"verdict": "stop", "reasons": ["critical: Scripts load from a CDN tied to the polyfill.io attack"], "score": 40, "grade": "F",
           "reportId": "r1", "digest": "cd" * 32, "scannedAt": "2026-12-17T07:00:00Z", "cached": False, "attestation": None}


async def test_trust_check_signs_unsigned_reports_and_links_verification():
    api = FakeTrustApi(dict(PAYLOAD))
    r = await trust_check(api, "shop.example", sign=signer, web_url="https://ship-safe.netlify.app", user="agent1caller")
    assert r.verdict == "stop" and r.grade == "F" and r.reasons
    assert api.attested == [("r1", ADDR, "sig1test")]
    assert r.signer == ADDR and r.signature == "sig1test"
    assert r.verify_url == "https://ship-safe.netlify.app/verify/r1"


async def test_trust_check_reuses_an_existing_signature():
    api = FakeTrustApi({**PAYLOAD, "attestation": {"signer": "agent1x", "signature": "sig1old"}})
    r = await trust_check(api, "shop.example", sign=signer)
    assert api.attested == [] and r.signature == "sig1old"


async def test_trust_check_failures_are_unknown_never_a_guess():
    r = await trust_check(FakeTrustApi(error=ApiError("blocked_address", "That address is private.")), "10.0.0.1", sign=signer)
    assert r.verdict == "unknown" and r.reasons == ["That address is private."] and r.signature is None
    r = await trust_check(FakeTrustApi(dict(PAYLOAD)), "  ", sign=signer)
    assert r.verdict == "unknown"


async def test_trust_check_never_claims_a_signature_it_failed_to_store():
    class NoAttest(FakeTrustApi):
        async def attest(self, *a):
            raise ApiError("bad_signature", "nope")

    r = await trust_check(NoAttest(dict(PAYLOAD)), "shop.example", sign=signer, web_url="https://x")
    assert r.signature is None and r.verify_url is None


# --- trust questions in chat (ISC-48) ----------------------------------------------------------------

WEB = "https://ship-safe.netlify.app"


async def test_visitor_trust_questions_get_the_signed_verdict_without_a_yes():
    for q in ("is shop.example safe to buy from?", "can I trust shop.example", "trust check shop.example",
              "should I buy from https://shop.example/checkout", "Is shop.example legit?"):
        api = FakeTrustApi(dict(PAYLOAD))
        state: dict = {}
        out = await run(Conversation(api, WEB, signer=signer), state, q)
        assert "pending" not in state, q
        assert "trust check: shop.example" in out[-1] and "STOP" in out[-1] and "40/100 (F)" in out[-1], q
        assert "polyfill.io" in out[-1]
        assert "can't tell you whether the seller is honest" in out[-1]
        assert f"Verify it: {WEB}/verify/r1" in out[-1]
        assert api.attested == [("r1", ADDR, "sig1test")]


async def test_owner_requests_still_ask_for_authorization():
    api = FakeTrustApi(dict(PAYLOAD))
    state: dict = {}
    out = await run(Conversation(api, WEB, signer=signer), state, "check shop.example")
    assert state["pending"]["host"] == "shop.example" and "YES" in out[-1]


async def test_unknown_is_no_evidence_and_claims_no_signature():
    api = FakeTrustApi(error=ApiError("unreachable", "The site did not answer."))
    out = await run(Conversation(api, WEB, signer=signer), {}, "is down.example safe?")
    assert "UNKNOWN" in out[-1] and "not a pass" in out[-1] and "The site did not answer." in out[-1]
    assert "Signed" not in out[-1] and "check down.example" not in out[-1]


async def test_unsigned_verdict_makes_no_signature_claim():
    out = await run(Conversation(FakeTrustApi(dict(PAYLOAD)), WEB, signer=None), {}, "is shop.example safe to buy from?")
    assert "STOP" in out[-1] and "Signed" not in out[-1] and "/verify/" not in out[-1]


async def test_intro_offers_the_trust_question():
    out = await run(Conversation(FakeTrustApi(dict(PAYLOAD))), {}, "hi")
    assert "safe to buy from" in out[-1]
