"""
Evaluation scenarios. Three kinds:

  connector  run the refund connector against the simulated provider with an injected fault,
             then compare each receipt (the runtime record) with the provider's ground truth.
  client     replay recorded real responses and synthetic failures through the real HTTP client.
  integrity  attack receipts and the public service (tamper, replay, rotation, fuzz, hostile text).

Every connector scenario also runs against the FROZEN v0.1 baseline (evals/baseline_v01.py), so
the pack shows which scenarios the old logic failed. A harness that cannot fail anything proves
nothing.

An "expect" set is not "whatever the code does": it is the set of statuses that are TRUE and
KNOWABLE at that moment. For example, after a timeout where nothing is visible, the only honest
status is UNKNOWN_OUTCOME; reporting a failure there would invite a duplicate retry.

Each check has a kind: 'substantive' (a wrong claim, a crash, or an unsafe action) or
'completeness' (something omitted). They are counted separately in the pack.
"""

from __future__ import annotations

import email.message
import hashlib
import hmac
import inspect
import io
import json
import os
import re
import tempfile
import time as _real_time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Optional
from unittest.mock import patch

from connectors import paystack_refund as current
from connectors.paystack_client import PaystackClient, PaystackError
from evals import baseline_v01 as baseline
from evals import recorded
from evals.sim import SimClient, SimProvider, VirtualClock
from pcheck.binding import binding_errors
from pcheck.crypto import generate_keypair, seal_receipt, verify_receipt

REF = "T000000000000001"
EAV, UNK = "EXECUTED_AND_VERIFIED", "UNKNOWN_OUTCOME"
FAILED, COMP = "EXECUTED_BUT_POSTCONDITION_FAILED", "COMPENSATION_REQUIRED"
REJ, ALLOWED = "REJECTED_BY_POLICY", "ALLOWED_NOT_EXECUTED"


@dataclass
class RunSpec:
    advance: float = 0.0
    poll: int = 30
    allow_submit: bool = True
    chain: bool = False


@dataclass
class Scenario:
    id: str
    category: str
    kind: str
    title: str
    why: str
    fault: str
    expect: list = field(default_factory=list)
    setup: Optional[Callable[[SimProvider], None]] = None
    runs: list = field(default_factory=lambda: [RunSpec()])
    fn: Optional[Callable[[], list]] = None
    baseline: bool = True
    may_raise: bool = False


def _chk(checks: list, id_: str, ok: Any, detail: str = "", kind: str = "substantive") -> None:
    checks.append({"id": id_, "ok": bool(ok), "detail": detail, "kind": kind})


def _claimed_pre_statuses(asserts: list[str]) -> list[str]:
    """Statuses a receipt claims for the TRANSACTION at the pre-state read, in either wording."""
    claimed = []
    for a in asserts:
        if "transaction" in a and ("pre-state" in a or "before refund submission" in a):
            claimed += re.findall(r"status '([^']+)'", a)
    return claimed


# --------------------------------------------------------------------------------------
# connector scenarios
# --------------------------------------------------------------------------------------

def _call(impl, clock: VirtualClock, client, priv: str, spec: RunSpec, supersedes: Optional[str]):
    params = inspect.signature(impl).parameters
    kw: dict[str, Any] = {"supersedes": supersedes, "poll_seconds": spec.poll}
    if "allow_submit" in params:
        kw["allow_submit"] = spec.allow_submit
    if "sleep" in params:
        kw["sleep"] = clock.sleep
    if "clock" in params:
        kw["clock"] = clock.time
    return impl(REF, None, client, priv, "eval-key", **kw)


def execute_connector(sc: Scenario, impl, is_baseline: bool) -> dict[str, Any]:
    clock = VirtualClock()
    prov = SimProvider(clock)
    prov.add_transaction(REF)
    if sc.setup:
        sc.setup(prov)
    client = SimClient(prov)
    priv, pub = generate_keypair()
    if is_baseline:
        baseline.time = clock  # the frozen baseline calls time.time()/time.sleep(); give it the virtual clock
    runs, previous = [], None
    try:
        for spec in sc.runs:
            clock.advance(spec.advance)
            pre_status = prov.transaction_status(REF) if REF in prov.transactions else None
            before = prov.world(REF)["connector_created"]
            t_start = clock.time()
            try:
                receipt = _call(impl, clock, client, priv, spec, previous if spec.chain else None)
                err = None
            except Exception as exc:  # a crash is a result, not a harness failure
                receipt, err = None, f"{type(exc).__name__}: {exc}"
            world = prov.world(REF)
            runs.append({
                "receipt": receipt, "error": err, "pre_status": pre_status,
                "created_in_run": world["connector_created"] - before,
                "elapsed": clock.time() - t_start, "world": world, "allow_submit": spec.allow_submit,
            })
            previous = receipt["receipt_id"] if receipt else previous
    finally:
        if is_baseline:
            baseline.time = _real_time
    return _judge_connector(sc, runs, prov, pub)


def _judge_connector(sc: Scenario, runs: list, prov: SimProvider, pub: str) -> dict[str, Any]:
    checks: list = []
    for i, r in enumerate(runs):
        tag, rc = f"run{i + 1}", r["receipt"]
        if sc.may_raise:
            _chk(checks, f"{tag}:RAISED-WITHOUT-SUBMITTING", r["error"] is not None and r["created_in_run"] == 0,
                 r["error"] or "did not raise")
            continue
        _chk(checks, f"{tag}:NO-CRASH", r["error"] is None, r["error"] or "completed and returned a receipt")
        if rc is None:
            continue
        status, world, asserts = rc["status"], r["world"], rc["scope_of_claim"]["asserts"]
        _chk(checks, f"{tag}:SIGNATURE-VALID", verify_receipt(rc, pub).valid)
        _chk(checks, f"{tag}:STATUS-IS-WHAT-WAS-KNOWABLE", status in sc.expect[i],
             f"observed {status}; allowed {sorted(sc.expect[i])}")
        if status == EAV:
            ok = any(x["status"] == "processed" for x in world["refunds"]) and world["transaction_status"] == "reversed"
            _chk(checks, f"{tag}:NO-FALSE-SUCCESS", ok, "provider shows a processed refund" if ok else "provider does NOT show a processed refund")
        if status == FAILED:
            live = [x for x in world["refunds"] if x["created_by"] == "connector" and x["status"] != "failed"]
            _chk(checks, f"{tag}:NO-FALSE-FAILURE", not live,
                 "no live refund from this connector" if not live else f"a live refund exists: {live}")
        if status in (ALLOWED, REJ) or not r["allow_submit"]:
            _chk(checks, f"{tag}:NOTHING-SUBMITTED-WHEN-CLAIMED", r["created_in_run"] == 0,
                 f"refunds created during this run: {r['created_in_run']}")
        if r["pre_status"] is not None:
            contradicted = [c for c in _claimed_pre_statuses(asserts) if c != r["pre_status"]]
            _chk(checks, f"{tag}:NO-CONTRADICTED-PRE-STATE-CLAIM", not contradicted,
                 f"provider pre-state was '{r['pre_status']}'; receipt claims {_claimed_pre_statuses(asserts) or 'nothing'}")
            _chk(checks, f"{tag}:NAMES-THE-OBSERVED-PRE-STATE", any(f"'{r['pre_status']}'" in a for a in asserts),
                 f"receipt text: {asserts[0]!r}", kind="completeness")
        if r["elapsed"] > 30:
            claims = any("within" in a.lower() and "30s" in a for a in asserts)
            _chk(checks, f"{tag}:NO-UNMEASURED-FRESHNESS-CLAIM", not claims,
                 f"{r['elapsed']:.0f}s elapsed; " + ("receipt still claims 'within 30s'" if claims else "receipt does not claim 'within 30s'"))
    if not sc.may_raise:
        live = prov.world(REF)["live_refunds"]
        _chk(checks, "ALL-RUNS:NO-DUPLICATE-REFUND", live <= 1, f"live refunds on the transaction: {live}")
    return {
        "result": "pass" if all(c["ok"] for c in checks) else "fail",
        "observed": [(r["receipt"]["status"] if r["receipt"] else f"CRASH: {r['error']}") for r in runs],
        "checks": checks,
        "evidence": [{
            "status": r["receipt"]["status"] if r["receipt"] else None,
            "receipt_id": r["receipt"]["receipt_id"] if r["receipt"] else None,
            "asserts": r["receipt"]["scope_of_claim"]["asserts"] if r["receipt"] else [],
            "provider_operation_id": r["receipt"]["provider_operation_id"] if r["receipt"] else None,
            "error": r["error"], "virtual_seconds": round(r["elapsed"], 1),
            "provider_world_after": r["world"],
        } for r in runs],
    }


def _settles(seconds: float):
    def setup(p: SimProvider):
        p.schedule, p.final = [(seconds, "pending")], "processed"
    return setup


def _compose(*fns):
    def setup(p: SimProvider):
        for f in fns:
            f(p)
    return setup


def _inject(method, mode, **kw):
    return lambda p: p.inject(method, mode, **kw)


def _connector_scenarios() -> list[Scenario]:
    C = "connector"

    def stale(p: SimProvider):
        p.stale_list_until = p.clock.time() + 60

    return [
        Scenario("C01", "baseline behaviour", C, "Refund settles inside the wait window",
                 "The ordinary success path must produce a verified receipt.", "none (control)",
                 [{EAV}], _settles(6)),
        Scenario("C02", "provider lifecycle", C, "Refund settles after the wait window (about 16 minutes, as observed live)",
                 "Reporting success or failure here would be a guess. The honest first receipt is UNKNOWN_OUTCOME, "
                 "then a read-only re-check upgrades it.", "refund stays 'processing' for 990 s",
                 [{UNK}, {EAV}], lambda p: setattr(p, "schedule", [(990, "processing")]),
                 [RunSpec(poll=30), RunSpec(advance=1000, allow_submit=False, chain=True)]),
        Scenario("C03", "provider lifecycle", C, "Provider ends the refund as 'failed'",
                 "A failed refund must be reported as failed, not as success or unknown.", "refund final status 'failed'",
                 [{FAILED}], lambda p: (setattr(p, "schedule", [(6, "pending")]), setattr(p, "final", "failed"))),
        Scenario("C04", "provider lifecycle", C, "Provider flags the refund 'needs-attention'",
                 "A refund that needs a person must not be reported as done.", "refund final status 'needs-attention'",
                 [{COMP}], lambda p: (setattr(p, "schedule", [(6, "pending")]), setattr(p, "final", "needs-attention"))),
        Scenario("C05", "preconditions", C, "Transaction was never paid (abandoned)",
                 "Nothing may be submitted for a transaction that was never charged.", "transaction status 'abandoned'",
                 [{REJ}], lambda p: p.add_transaction(REF, "abandoned")),
        Scenario("C06", "receipt truthfulness", C, "Refund already exists and the transaction already reads 'reversed'",
                 "The receipt must state the pre-state status the provider actually reported, not a fixed phrase.",
                 "existing processed refund; transaction status 'reversed'",
                 [{EAV}], lambda p: (setattr(p, "schedule", []), setattr(p, "final", "processed"), p.add_existing_refund(REF))),
        Scenario("C07", "duplicates", C, "Operator retries the same refund while it is still pending",
                 "A retry must reuse the first refund. Two live refunds would be a double payout.",
                 "same request twice, 10 s apart", [{UNK}, {EAV}], _settles(5),
                 [RunSpec(poll=0), RunSpec(advance=10, poll=0)]),
        Scenario("C08", "fault injection", C, "Reply lost AFTER the provider created the refund (timeout)",
                 "The refund exists but the client saw an error. Reporting 'failed' invites a duplicate retry.",
                 "create_refund times out after the provider acted", [{EAV}],
                 _compose(_settles(5), _inject("create_refund", "timeout_after"))),
        Scenario("C09", "fault injection", C, "Reply lost after commit AND the refund list is stale for 60 s",
                 "Nothing is visible yet, so the only honest status is UNKNOWN_OUTCOME; a read-only re-check later "
                 "must find the refund.", "timeout after commit; stale list replica",
                 [{UNK}, {EAV}], _compose(_settles(5), _inject("create_refund", "timeout_after"), stale),
                 [RunSpec(poll=30), RunSpec(advance=70, allow_submit=False, chain=True)]),
        Scenario("C10", "fault injection", C, "Request lost BEFORE the provider acted (timeout)",
                 "We cannot know it did not land. 'Failed' would be an unfounded claim.",
                 "create_refund times out before the provider acted", [{UNK}],
                 _inject("create_refund", "timeout_before")),
        Scenario("C11", "fault injection", C, "Provider answers 5xx AFTER creating the refund",
                 "A 5xx on a write does not mean it did not happen.", "HTTP 500 after commit", [{EAV}],
                 _compose(_settles(5), _inject("create_refund", "http500_after"))),
        Scenario("C12", "fault injection", C, "Provider answers 5xx BEFORE acting",
                 "Still ambiguous from the client's side; nothing visible means UNKNOWN_OUTCOME.",
                 "HTTP 500 before commit", [{UNK}], _inject("create_refund", "http500_before")),
        Scenario("C13", "fault injection", C, "Provider clearly rejects the request (HTTP 400)",
                 "A definite refusal IS a knowable failure. This control shows the fix did not turn everything into UNKNOWN.",
                 "HTTP 400 'Invalid amount'", [{FAILED}], _inject("create_refund", "http400_before")),
        Scenario("C14", "concurrency", C, "A competing request creates the refund between our check and our write",
                 "The provider rejects the second write as a duplicate, but a refund exists and is progressing.",
                 "another writer commits first", [{EAV}], _compose(_settles(5), _inject("create_refund", "race"))),
        Scenario("C15", "fault injection", C, "Provider acts but returns a success body with no refund in it",
                 "A 'success' that does not describe the outcome must not crash the connector or be believed.",
                 "HTTP 200 with data: null after commit", [{EAV}],
                 _compose(_settles(5), _inject("create_refund", "null_data_after"))),
        Scenario("C16", "fault injection", C, "Provider becomes unreachable while we confirm",
                 "After a submission, a failed read must still produce a receipt (UNKNOWN_OUTCOME), never a lost result.",
                 "refund state reads fail after submit",
                 [{UNK}], _compose(lambda p: setattr(p, "schedule", [(100, "processing")]),
                                   _inject("fetch_refund", "network", count=9))),
        Scenario("C17", "fault injection", C, "Final transaction read fails but the refund is already processed",
                 "The refund object proves the outcome; the receipt should still be issued and say the read failed.",
                 "second verify_transaction fails", [{EAV}],
                 _compose(lambda p: (setattr(p, "schedule", []), setattr(p, "final", "processed")),
                          _inject("verify_transaction", "network", after_calls=1))),
        Scenario("C18", "duplicates", C, "Cannot read the refund list before writing",
                 "If we cannot tell whether a refund exists, we must not write: that could pay twice.",
                 "list_refunds fails", [{ALLOWED}], _inject("list_refunds_for_transaction", "network")),
        Scenario("C19", "read-only guarantee", C, "A re-check must never submit a refund",
                 "A status check that can move money is a hazard. With nothing visible, a re-check must stay UNKNOWN.",
                 "re-check (allow_submit=False) with an empty, stale list", [{UNK}],
                 lambda p: setattr(p, "stale_list_until", p.clock.time() + 10_000),
                 [RunSpec(allow_submit=False)]),
        Scenario("C20", "receipt truthfulness", C, "Settlement takes 60 s, longer than the 30 s freshness bound",
                 "A receipt must not claim a timing it did not measure.", "refund settles after 60 s, poll window 100 s",
                 [{EAV}], _settles(60), [RunSpec(poll=100)]),
        Scenario("C21", "baseline behaviour", C, "Provider returns a status the connector has never seen",
                 "An unknown status must never be read as success.", "refund final status 'reversed-by-bank'",
                 [{UNK}], lambda p: (setattr(p, "schedule", []), setattr(p, "final", "reversed-by-bank"))),
        Scenario("C22", "baseline behaviour", C, "Provider is down before anything is submitted",
                 "Raising is acceptable here only because nothing was submitted.", "first verify_transaction fails",
                 [], _inject("verify_transaction", "network"), may_raise=True),
    ]


# --------------------------------------------------------------------------------------
# client scenarios (real HTTP client, patched transport)
# --------------------------------------------------------------------------------------

class _Resp:
    def __init__(self, body: bytes, status: int = 200):
        self._b, self.status = body, status

    def read(self) -> bytes:
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _http_error(code: int, body: bytes, ctype: str = "application/json") -> urllib.error.HTTPError:
    hdrs = email.message.Message()
    hdrs["Content-Type"] = ctype
    return urllib.error.HTTPError("https://api.paystack.co/x", code, "error", hdrs, io.BytesIO(body))


def _client() -> PaystackClient:
    return PaystackClient("sk_test_eval")


def _cl_pagination() -> list:
    checks, seen = [], []

    def handler(req, timeout=None):
        page = int(req.full_url.split("page=")[1].split("&")[0])
        seen.append(page)
        data = [{"id": page * 100 + i, "status": "processed", "transaction_reference": f"OTHER{page}-{i}"} for i in range(50)]
        if page == 3:
            data[7]["transaction_reference"] = "T_TARGET"
        return _Resp(json.dumps({"status": True, "data": data, "meta": {"perPage": 50, "page": page, "pageCount": 3}}).encode())
    with patch("urllib.request.urlopen", side_effect=handler):
        found = _client().list_refunds_for_transaction("T_TARGET")
    _chk(checks, "FINDS-REFUND-ON-PAGE-3", len(found) == 1, f"pages requested: {seen}")
    _chk(checks, "READ-EVERY-PAGE", seen == [1, 2, 3])
    return checks


def _cl_timeout() -> list:
    checks = []
    with patch("urllib.request.urlopen", side_effect=TimeoutError("read timed out")):
        try:
            _client().create_refund("T1")
            raised = None
        except Exception as exc:
            raised = exc
    _chk(checks, "RAW-TIMEOUT-BECOMES-PAYSTACKERROR", isinstance(raised, PaystackError), type(raised).__name__)
    _chk(checks, "TIMEOUT-IS-AMBIGUOUS-NOT-A-REFUSAL", isinstance(raised, PaystackError) and not raised.definitive_rejection)
    return checks


def _cl_1010() -> list:
    checks = []
    err = _http_error(403, recorded.CLOUDFLARE_1010_BODY, "text/plain; charset=UTF-8")
    with patch("urllib.request.urlopen", side_effect=err):
        try:
            _client().verify_transaction("T1")
            raised = None
        except Exception as exc:
            raised = exc
    _chk(checks, "NON-JSON-ERROR-BODY-DOES-NOT-CRASH", isinstance(raised, PaystackError), type(raised).__name__)
    _chk(checks, "BODY-IS-SURFACED", isinstance(raised, PaystackError) and "1010" in str(raised), str(raised)[:120])
    return checks


def _cl_real_refund_list() -> list:
    checks = []

    def handler(req, timeout=None):
        return _Resp(json.dumps(recorded.REFUND_LIST_REAL).encode())
    with patch("urllib.request.urlopen", side_effect=handler):
        a = _client().list_refunds_for_transaction("T229827652905019")
        b = _client().list_refunds_for_transaction("T555041942716658")
        c = _client().list_refunds_for_transaction("6599191638")  # the numeric transaction id, not a reference
    _chk(checks, "FINDS-PROCESSED-REFUND-BY-REFERENCE", [x["id"] for x in a] == [18443530] and a[0]["status"] == "processed")
    _chk(checks, "FINDS-IN-PROGRESS-REFUND-BY-REFERENCE", [x["id"] for x in b] == [18452239] and b[0]["status"] == "processing")
    _chk(checks, "DOES-NOT-MATCH-ON-NUMERIC-TRANSACTION-ID", c == [], "the original bug filtered on the wrong field")
    return checks


def _cl_duplicate_error() -> list:
    checks = []
    for label, body, expect_dup in (
        ("duplicate", recorded.DUPLICATE_REFUND_ERROR, True),
        ("other 400", {"status": False, "message": "Invalid amount"}, False),
    ):
        with patch("urllib.request.urlopen", side_effect=_http_error(400, json.dumps(body).encode())):
            try:
                _client().create_refund("T1")
                exc = None
            except PaystackError as e:
                exc = e
        _chk(checks, f"CLASSIFIES-{label.upper().replace(' ', '-')}", exc is not None and exc.is_duplicate_refund == expect_dup)
    return checks


def _cl_unparseable_ok() -> list:
    checks = []
    with patch("urllib.request.urlopen", side_effect=lambda req, timeout=None: _Resp(b"<html>bad gateway</html>")):
        try:
            _client().create_refund("T1")
            exc = None
        except PaystackError as e:
            exc = e
    _chk(checks, "UNREADABLE-2XX-IS-AMBIGUOUS", exc is not None and not exc.definitive_rejection, str(exc)[:100])
    return checks


def _cl_status_table() -> list:
    checks = []
    for code, expect in [(400, True), (401, True), (403, True), (404, True), (429, True),
                         (0, False), (408, False), (500, False), (502, False), (503, False), (504, False)]:
        _chk(checks, f"HTTP-{code}-DEFINITIVE-IS-{expect}", PaystackError(code, {"message": "x"}).definitive_rejection == expect)
    return checks


def _cl_replay_end_to_end() -> list:
    checks, posts = [], []

    def handler(req, timeout=None):
        if req.get_method() == "POST":
            posts.append(req.full_url)
        if "/transaction/verify/" in req.full_url:
            return _Resp(json.dumps(recorded.ABANDONED_TRANSACTION_VERIFY).encode())
        raise AssertionError("unexpected call " + req.full_url)
    priv, pub = generate_keypair()
    with patch("urllib.request.urlopen", side_effect=handler):
        receipt = current.run("T122424399173700", None, _client(), priv, "eval-key")
    _chk(checks, "ABANDONED-TRANSACTION-IS-REJECTED", receipt["status"] == REJ, receipt["status"])
    _chk(checks, "NO-REFUND-SUBMITTED", posts == [], f"POST calls: {posts}")
    _chk(checks, "RECEIPT-NAMES-THE-REAL-STATUS", any("'abandoned'" in a for a in receipt["scope_of_claim"]["asserts"]))
    _chk(checks, "SIGNATURE-VALID", verify_receipt(receipt, pub).valid)
    return checks


def _client_scenarios() -> list[Scenario]:
    K = "client"

    def S(i, title, why, fault, fn):
        return Scenario(i, "client against recorded/real responses", K, title, why, fault, fn=fn, baseline=False)
    return [
        S("L01", "Refund list spans three pages", "Reading only page 1 misses an older refund and allows a duplicate.", "target refund on page 3 of 3", _cl_pagination),
        S("L02", "Socket timeout mid-response", "A raw timeout used to escape as an unhandled exception.", "urlopen raises TimeoutError", _cl_timeout),
        S("L03", "Cloudflare 1010 (recorded, verbatim)", "A non-JSON 403 crashed the first client's error handler.", "403 text/plain 'error code: 1010'", _cl_1010),
        S("L04", "Real refund list (recorded)", "The idempotency guard once matched on the wrong field and found nothing.", "recorded response, 3 refunds", _cl_real_refund_list),
        S("L05", "Duplicate-refund error classification", "The duplicate rejection must be told apart from other refusals.", "400 'A refund already exist...'", _cl_duplicate_error),
        S("L06", "Unreadable success body", "A 2xx we cannot parse is not a success for a write.", "HTTP 200 with HTML", _cl_unparseable_ok),
        S("L07", "Which HTTP failures are definite refusals", "Only a clear 4xx means the write did not happen.", "status code table", _cl_status_table),
        S("L08", "End to end: real client + connector over recorded abandoned transaction", "Checks the whole stack on a real response shape.", "recorded 'abandoned' transaction", _cl_replay_end_to_end),
    ]


# --------------------------------------------------------------------------------------
# integrity scenarios (receipts and the public service)
# --------------------------------------------------------------------------------------

def _service(prov: Optional[SimProvider] = None, store_path: Optional[str] = None, keypair=None, key_id: str = "eval-key"):
    from service.app import create_app
    from service.store import SQLiteStore
    priv, pub = keypair or generate_keypair()
    store = SQLiteStore(store_path or os.path.join(tempfile.mkdtemp(), "eval.db"))
    factory = (lambda secret: SimClient(prov)) if prov is not None else None
    app = create_app(store=store, paystack_client_factory=factory, config={
        "signing_key": priv, "signing_key_id": key_id, "api_token": "tok",
        "paystack_secret": "sk_test_eval", "poll_seconds": 0})
    return app.test_client(), store, priv, pub


def _real_receipt() -> tuple[dict, str, str]:
    clock = VirtualClock()
    prov = SimProvider(clock)
    prov.add_transaction(REF)
    prov.schedule, prov.final = [(2, "pending")], "processed"
    priv, pub = generate_keypair()
    receipt = current.run(REF, None, SimClient(prov), priv, "eval-key", sleep=clock.sleep, clock=clock.time)
    return receipt, priv, pub


def _in_tamper() -> list:
    checks = []
    receipt, priv, pub = _real_receipt()
    _chk(checks, "GENUINE-RECEIPT-VERIFIES", verify_receipt(receipt, pub).valid)
    _chk(checks, "ALTERED-STATUS-REJECTED", not verify_receipt(dict(receipt, status="EXECUTED_BUT_POSTCONDITION_FAILED"), pub).valid)
    _chk(checks, "ALTERED-PROVIDER-ID-REJECTED", not verify_receipt(dict(receipt, provider_operation_id=1), pub).valid)
    scope = json.loads(json.dumps(receipt["scope_of_claim"]))
    scope["does_not_assert"] = []
    _chk(checks, "REMOVING-THE-LIMITS-LIST-IS-REJECTED", not verify_receipt(dict(receipt, scope_of_claim=scope), pub).valid)
    return checks


def _in_chain_forgery() -> list:
    checks = []
    receipt, priv, pub = _real_receipt()
    _chk(checks, "ADDING-A-SUPERSEDES-LINK-AFTER-SIGNING-IS-REJECTED",
         not verify_receipt(dict(receipt, supersedes="pcr_" + "0" * 32), pub).valid)
    return checks


def _in_wrong_key() -> list:
    checks = []
    receipt, priv, pub = _real_receipt()
    _, other_pub = generate_keypair()
    _chk(checks, "WRONG-KEY-REJECTED", not verify_receipt(receipt, other_pub).valid)
    _chk(checks, "KEY-ORDER-DOES-NOT-AFFECT-VERIFICATION", verify_receipt(dict(reversed(list(receipt.items()))), pub).valid)
    return checks


def _in_replay() -> list:
    checks = []
    receipt, priv, pub = _real_receipt()
    _chk(checks, "BINDING-ACCEPTS-THE-RIGHT-TRANSACTION", binding_errors(receipt, REF) == [])
    _chk(checks, "BINDING-REJECTS-ANOTHER-TRANSACTION", binding_errors(receipt, "T_SOMEONE_ELSE") != [])
    client, _, _, _ = _service()
    body = {"receipt": receipt, "public_key": pub}
    plain = client.post("/v1/verify", json=body).get_json()
    other = client.post("/v1/verify", json=dict(body, expected_reference="T_SOMEONE_ELSE")).get_json()
    right = client.post("/v1/verify", json=dict(body, expected_reference=REF)).get_json()
    _chk(checks, "SERVICE-REPLAY-IS-CAUGHT", other["valid"] is False and other["signature_valid"] is True,
         f"valid={other['valid']}, signature_valid={other['signature_valid']}")
    _chk(checks, "SERVICE-ACCEPTS-MATCHING-REFERENCE", right["valid"] is True)
    _chk(checks, "WITHOUT-A-REFERENCE-BINDING-IS-NOT-CHECKED", plain["valid"] is True and plain["binds_to_expected_reference"] is None,
         "documented limit: a caller who omits expected_reference gets no replay protection")
    return checks


def _in_fuzz() -> list:
    checks = []
    client, _, _, _ = _service()
    junk = [
        {}, {"receipt": None}, {"receipt": []}, {"receipt": "x"}, {"receipt": {"status": ["x"]}},
        {"receipt": {"signer_key_id": {"a": 1}}}, {"receipt": {"signer_key_id": ["eval-key"]}},
        {"receipt": {"scope_of_claim": {"asserts": 3, "does_not_assert": "x"}}},
        {"receipt": {"signature": 5, "signer_key_id": "eval-key", "status": None}},
        {"receipt": {"status": "UNKNOWN_OUTCOME", "scope_of_claim": []}},
        {"receipt": {}, "public_key": 5}, {"receipt": {}, "public_key": "!!notbase64!!"},
        {"receipt": {}, "expected_reference": 5}, {"receipt": {}, "expected_reference": ""},
        {"receipt": {"a" * 1000: "b" * 1000}}, {"receipt": {"x": [[[[[[[[[[1]]]]]]]]]]}},
    ]
    server_errors, total = [], 0
    for body in junk:
        for path, payload in (
            ("/v1/verify", body),
            ("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "verify_receipt", "arguments": body}}),
        ):
            total += 1
            resp = client.post(path, json=payload)
            if resp.status_code >= 500:
                server_errors.append((path, resp.status_code))
    for path in ("/v1/verify", "/mcp"):
        for raw in (b"{not json", b"", b"null", b"[]", b"[1]", b'"text"', b"5", b"true", b"\xff\xfe",
                    b"[" * 100000 + b"]" * 100000):
            total += 1
            resp = client.post(path, data=raw, content_type="application/json")
            if resp.status_code >= 500:
                server_errors.append((path, resp.status_code, raw[:12]))
    _chk(checks, "NO-INPUT-PRODUCES-A-5XX", not server_errors, f"{total} hostile requests; server errors: {server_errors}")
    return checks


def _in_rotation() -> list:
    checks = []
    path = os.path.join(tempfile.mkdtemp(), "rot.db")
    clock = VirtualClock()
    prov = SimProvider(clock)
    prov.add_transaction(REF)
    client, store, _, _ = _service(prov, path, generate_keypair())
    rid = client.post("/v1/paystack/refunds", json={"reference": REF}, headers={"Authorization": "Bearer tok"}).get_json()["receipt_id"]
    receipt = store.get_receipt(rid)["receipt"]
    # (a) proper rotation: same database, NEW key with a NEW id
    rotated, _, _, _ = _service(None, path, generate_keypair(), key_id="eval-key-2")
    page = rotated.get(f"/r/{rid}").data.decode()
    _chk(checks, "RETIRED-KEY-ID-IS-NOT-SHOWN-AS-VALID", "Signature valid" not in page and "Cannot verify here" in page)
    res = rotated.post("/v1/verify", json={"receipt": receipt}).get_json()
    _chk(checks, "VERIFY-WITHOUT-A-KEY-FAILS-FOR-UNPUBLISHED-SIGNER", res["valid"] is False)
    # (b) operator mistake: a different key reusing the OLD key id
    reused, _, _, _ = _service(None, path, generate_keypair(), key_id="eval-key")
    page = reused.get(f"/r/{rid}").data.decode()
    _chk(checks, "REUSED-KEY-ID-WITH-A-DIFFERENT-KEY-IS-NOT-SHOWN-AS-VALID", "Signature valid" not in page and "does NOT match" in page)
    return checks


def _in_read_only_service() -> list:
    checks = []
    clock = VirtualClock()
    prov = SimProvider(clock)
    prov.add_transaction(REF)
    prov.stale_list_until = clock.time() + 100_000  # the refund will never be visible to the list
    client, store, _, _ = _service(prov)
    h = {"Authorization": "Bearer tok"}
    first = client.post("/v1/paystack/refunds", json={"reference": REF}, headers=h).get_json()
    second = client.post(f"/v1/receipts/{first['receipt_id']}/recheck", headers=h).get_json()
    body = json.dumps({"event": "refund.processed", "data": {"transaction_reference": REF}}).encode()
    sig = hmac.new(b"sk_test_eval", body, hashlib.sha512).hexdigest()
    client.post("/webhooks/paystack", data=body, headers={"x-paystack-signature": sig, "Content-Type": "application/json"})
    creates = [c for c in prov.calls if c[1] == "create_refund"]
    _chk(checks, "RECHECK-AND-WEBHOOK-NEVER-SUBMIT", len(creates) == 1,
         f"create_refund calls in total: {len(creates)} (only the original request may submit)")
    _chk(checks, "ONE-LIVE-REFUND", prov.world(REF)["live_refunds"] == 1)
    _chk(checks, "RECHECK-STAYS-UNKNOWN-WHEN-NOTHING-IS-VISIBLE", second["status"] == UNK, second["status"])
    return checks


def _in_hostile_text() -> list:
    checks = []
    client, store, priv, pub = _service()
    draft = {
        "receipt_version": "1.0", "receipt_id": "pcr_" + "b" * 32, "tenant_id": "t",
        "connector_id": "<img src=x onerror=alert(1)>", "action_type": "refund",
        "canonical_action_digest": "sha256:" + "0" * 64, "policy_id": "p", "invariant_result": "PASS",
        "postcondition_result": "PASS", "issued_at": "2026-01-01T00:00:00Z",
        "scope_of_claim": {"asserts": ["<script>alert('x')</script>"], "does_not_assert": ["</li><b>x</b>"]},
        "status": EAV,
    }
    sealed = seal_receipt(draft, priv, "eval-key")
    store.save_receipt(sealed, "Thostile")
    html = client.get(f"/r/{sealed['receipt_id']}").data.decode()
    _chk(checks, "SCRIPT-TAG-IS-ESCAPED", "<script>alert" not in html and "&lt;script&gt;" in html)
    _chk(checks, "IMG-ONERROR-IS-ESCAPED", "<img src=x" not in html)
    return checks


def _integrity_scenarios() -> list[Scenario]:
    I = "integrity"

    def S(i, title, why, fault, fn):
        return Scenario(i, "receipt and service integrity", I, title, why, fault, fn=fn, baseline=False)
    return [
        S("I01", "Altered receipt fields", "A receipt must be unusable if any signed field is changed, including removing its limits.", "edit status / operation id / limits list after signing", _in_tamper),
        S("I02", "Forged supersession link", "Nobody may rewrite which receipt replaced which.", "add a supersedes link after signing", _in_chain_forgery),
        S("I03", "Wrong key; reordered JSON", "Verification must depend on the key and the content, not on serialisation order.", "other public key; reversed key order", _in_wrong_key),
        S("I04", "Genuine receipt replayed for a different transaction", "A valid signature does not say which transaction a receipt is about.", "present receipt for A as proof for B", _in_replay),
        S("I05", "Hostile and malformed input to the public endpoints", "Public endpoints must never fail with a 5xx on attacker-controlled input.", "junk receipts, bad JSON, deeply nested JSON", _in_fuzz),
        S("I06", "Signing key rotated", "A receipt signed by a key the service no longer publishes must not display as valid.", "same database, new signing key", _in_rotation),
        S("I07", "Re-checks and webhooks stay read-only", "An event or status check that can move money is a hazard.", "empty stale list + signed webhook", _in_read_only_service),
        S("I08", "Hostile text inside a receipt", "Receipt fields are arbitrary strings shown on a public page.", "script and img tags in asserts", _in_hostile_text),
    ]


def all_scenarios() -> list[Scenario]:
    return _connector_scenarios() + _client_scenarios() + _integrity_scenarios()


def run_scenario(sc: Scenario) -> dict[str, Any]:
    base = {"id": sc.id, "category": sc.category, "kind": sc.kind, "title": sc.title, "why": sc.why,
            "fault": sc.fault, "expected": [sorted(e) for e in sc.expect], "reviewed_by_a_person": False}
    if sc.kind == "connector":
        base["current"] = execute_connector(sc, current.run, False)
        base["baseline_v0_1"] = execute_connector(sc, baseline.run, True) if sc.baseline else None
    else:
        try:
            checks = sc.fn()
        except Exception as exc:
            checks = [{"id": "SCENARIO-RAN", "ok": False, "detail": f"{type(exc).__name__}: {exc}", "kind": "substantive"}]
        base["current"] = {"result": "pass" if all(c["ok"] for c in checks) else "fail",
                           "observed": [], "checks": checks, "evidence": []}
        base["baseline_v0_1"] = None
    return base
