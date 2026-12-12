"""
The Paystack refund connector (v0.2): SNAPSHOT, COMMIT, CONFIRM, CHECK, then SEAL.

What changed from v0.1, each found by the evaluation harness in evals/ (see the
"findings" in the evidence pack):

  * A write whose outcome we cannot tell (network failure, timeout, 5xx, an unreadable
    success body) is no longer reported as "failed". We reconcile by reading the provider's
    refund list; if nothing is visible the receipt is UNKNOWN_OUTCOME and says so.
  * A 400 "refund already exists" (a race with another request) reuses that refund instead
    of reporting a failure.
  * If the refund list cannot be read we do NOT submit (that could duplicate); the receipt
    is ALLOWED_NOT_EXECUTED.
  * Reads that fail after a submission no longer lose the receipt; they give UNKNOWN_OUTCOME.
  * `allow_submit=False` makes a re-check strictly read-only: it can never move money.
  * Receipt text states what was actually observed (the real pre-state status, the measured
    seconds between reads) instead of fixed wording.

Usage:
    export PAYSTACK_SECRET_KEY=sk_test_...
    python -m connectors.paystack_refund <reference> [--amount KOBO]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from connectors.paystack_client import PaystackClient, PaystackError
from pcheck.binding import action_digest
from pcheck.crypto import seal_receipt

CONNECTOR_ID = "paystack-refunds-test"
CONNECTOR_VERSION = "0.2.0"
FRESHNESS_BOUND_SECONDS = 30

# A transaction that was ever successfully charged can carry a refund. Paystack moves a
# charged transaction's own status away from "success" once a refund is in progress
# ("reversal-pending", observed live) and to "reversed" once complete. "Never chargeable"
# (abandoned, failed) is the thing to reject.
REFUNDABLE_PRE_STATES = {"success", "reversal-pending", "reversal pending", "reversed"}

TERMINAL_SUCCESS = {"processed"}
TERMINAL_FAILURE = {"failed"}
NEEDS_ATTENTION = {"needs-attention", "needs_attention"}
IN_PROGRESS = {"pending", "processing"}


def _digest(obj: Any) -> str:
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def _find_live_refund(client, reference: str) -> tuple[Optional[dict], Optional[str]]:
    """(refund or None, read_error or None). A 'failed' refund does not count: retrying is allowed."""
    try:
        refunds = client.list_refunds_for_transaction(reference)
    except PaystackError as exc:
        return None, str(exc)
    if not isinstance(refunds, list):
        return None, "refund list was not a list"
    live = [r for r in refunds if isinstance(r, dict) and r.get("status") not in TERMINAL_FAILURE]
    return (live[0] if live else None), None


def run(
    reference: str,
    amount_kobo: Optional[int],
    client: PaystackClient,
    private_key: str,
    signer_key_id: str,
    supersedes: Optional[str] = None,
    poll_seconds: int = 30,
    allow_submit: bool = True,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.time,
) -> dict:
    t0 = clock()

    def seal(status: str, pc_result: str, asserts: list[str], *, pre_data=None, post_data=None,
             refund_data=None, extra_not_asserted: Optional[list[str]] = None) -> dict:
        return _build_and_seal(
            status=status,
            postcondition_result=pc_result,
            reference=reference,
            pre_data=pre_data or {},
            post_data=post_data,
            refund_data=refund_data,
            private_key=private_key,
            signer_key_id=signer_key_id,
            supersedes=supersedes,
            asserts=asserts,
            does_not_assert=[
                "that the customer was notified of the refund",
                "that this was the only refund ever issued on this transaction outside this connector's visibility",
                "that Paystack's own refund-processing bank rails settled synchronously",
            ] + (extra_not_asserted or []),
        )

    # --- SNAPSHOT: fresh authoritative pre-state read. A failure here propagates: nothing was submitted. ---
    pre_resp = client.verify_transaction(reference)
    pre_data = pre_resp.get("data") if isinstance(pre_resp, dict) else None
    pre_data = pre_data if isinstance(pre_data, dict) else {}
    pre_status = pre_data.get("status")
    saw = f"Paystack reported transaction {reference} at status '{pre_status}' at the pre-state read"

    if pre_status not in REFUNDABLE_PRE_STATES:
        return seal(
            "REJECTED_BY_POLICY", "FAIL",
            [saw + f", which is not in the refundable set {sorted(REFUNDABLE_PRE_STATES)}; nothing was submitted"],
            pre_data=pre_data, extra_not_asserted=["that a refund was attempted"],
        )

    # --- Idempotency guard: Paystack has no Idempotency-Key header, so we check before we write. ---
    refund_data, list_error = _find_live_refund(client, reference)
    note = "reused existing refund"

    if list_error is not None:
        # Cannot tell whether a refund already exists. Submitting could duplicate, so do not.
        status = "ALLOWED_NOT_EXECUTED" if allow_submit else "UNKNOWN_OUTCOME"
        return seal(
            status, "UNKNOWN",
            [saw, f"the refund list could not be read ({list_error}), so no refund was submitted by this check"],
            pre_data=pre_data,
            extra_not_asserted=["that a refund does or does not already exist"],
        )

    if refund_data is None:
        if not allow_submit:
            return seal(
                "UNKNOWN_OUTCOME", "UNKNOWN",
                [saw, "this was a read-only re-check and no live refund is visible; it did not submit one"],
                pre_data=pre_data,
                extra_not_asserted=["that no refund exists: an earlier submission may not be visible yet"],
            )

        # --- COMMIT ---
        ambiguity: Optional[str] = None
        try:
            commit = client.create_refund(reference, amount_kobo)
            data = commit.get("data") if isinstance(commit, dict) else None
            if isinstance(data, dict) and data.get("id") is not None:
                refund_data, note = data, "submitted new refund"
            else:
                ambiguity = "the submission response did not contain a refund"
        except PaystackError as exc:
            if exc.is_duplicate_refund:
                refund_data, read_err = _find_live_refund(client, reference)
                if refund_data is None:
                    return seal(
                        "UNKNOWN_OUTCOME", "UNKNOWN",
                        [saw, "Paystack answered that a refund already exists for this transaction, but it was not "
                              "visible in the refund list" + (f" ({read_err})" if read_err else "")],
                        pre_data=pre_data,
                    )
                note = "found an existing refund after Paystack rejected the submission as a duplicate"
            elif exc.definitive_rejection:
                return seal(
                    "EXECUTED_BUT_POSTCONDITION_FAILED", "FAIL",
                    [saw, f"Paystack refused the refund submission: {exc}"],
                    pre_data=pre_data, refund_data={"error": str(exc)},
                    extra_not_asserted=["that any refund was created"],
                )
            else:
                ambiguity = f"the submission outcome is ambiguous ({exc})"

        if refund_data is None:
            # The write may or may not have landed. Look again before saying anything.
            refund_data, read_err = _find_live_refund(client, reference)
            if refund_data is None:
                return seal(
                    "UNKNOWN_OUTCOME", "UNKNOWN",
                    [saw, f"{ambiguity}; no live refund is visible yet"
                          + (f" (reconciliation read failed: {read_err})" if read_err else "")],
                    pre_data=pre_data,
                    extra_not_asserted=["that the refund was not created: it may still appear"],
                )
            note = f"found a refund after an ambiguous submission ({ambiguity})"

    # --- CONFIRM: bounded poll of the refund's state; refunds are asynchronous. ---
    refund_id = refund_data.get("id")
    state = refund_data
    read_problem: Optional[str] = None
    deadline = clock() + poll_seconds
    while refund_id is not None and state.get("status") in IN_PROGRESS and clock() < deadline:
        sleep(2)
        try:
            resp = client.fetch_refund(refund_id)
        except PaystackError as exc:
            read_problem = f"the refund state could not be re-read ({exc})"
            break
        fresh = resp.get("data") if isinstance(resp, dict) else None
        if not isinstance(fresh, dict):
            read_problem = "the refund state response was not readable"
            break
        state = fresh

    post_data: Optional[dict] = None
    try:
        post_resp = client.verify_transaction(reference)
        pd = post_resp.get("data") if isinstance(post_resp, dict) else None
        post_data = pd if isinstance(pd, dict) else None
    except PaystackError as exc:
        read_problem = (read_problem + "; " if read_problem else "") + f"the post-state transaction read failed ({exc})"
    elapsed = clock() - t0

    refund_status = state.get("status")
    if read_problem and refund_status in IN_PROGRESS:
        status, pc = "UNKNOWN_OUTCOME", "UNKNOWN"
    elif refund_status in TERMINAL_SUCCESS:
        status, pc = "EXECUTED_AND_VERIFIED", "PASS"
    elif refund_status in TERMINAL_FAILURE:
        status, pc = "EXECUTED_BUT_POSTCONDITION_FAILED", "FAIL"
    elif refund_status in NEEDS_ATTENTION:
        status, pc = "COMPENSATION_REQUIRED", "FAIL"
    else:
        status, pc = "UNKNOWN_OUTCOME", "UNKNOWN"

    if elapsed <= FRESHNESS_BOUND_SECONDS:
        timing = f"the post-state read occurred {elapsed:.0f}s after the pre-state read (within the {FRESHNESS_BOUND_SECONDS}s bound)"
    else:
        timing = f"the post-state read occurred {elapsed:.0f}s after the pre-state read (EXCEEDS the {FRESHNESS_BOUND_SECONDS}s bound)"

    asserts = [saw, f"refund {note}: refund id {refund_id}, status '{refund_status}'", timing]
    if read_problem:
        asserts.append(f"read problem: {read_problem}")
    return seal(status, pc, asserts, pre_data=pre_data, post_data=post_data, refund_data=state)


def _build_and_seal(
    *,
    status: str,
    postcondition_result: str,
    reference: str,
    pre_data: dict,
    post_data: Optional[dict],
    refund_data: Optional[dict],
    private_key: str,
    signer_key_id: str,
    asserts: list[str],
    does_not_assert: list[str],
    supersedes: Optional[str] = None,
) -> dict:
    receipt = {
        "receipt_version": "1.0",
        "receipt_id": f"pcr_{uuid.uuid4().hex}",
        "tenant_id": "self-serve-demo",
        "connector_id": CONNECTOR_ID,
        "connector_version": CONNECTOR_VERSION,
        "action_type": "refund",
        "canonical_action_digest": action_digest("refund", reference),
        "policy_id": "manual-test-run",
        "invariant_result": "PASS",
        "pre_state_commitment": _digest(pre_data),
        "pre_state_version": pre_data.get("status"),
        "idempotency_key": None,  # Paystack has no native one; see the idempotency guard
        "provider_operation_id": (refund_data or {}).get("id"),
        "post_state_commitment": _digest(post_data) if post_data is not None else None,
        "post_state_version": (post_data or {}).get("status"),
        "postcondition_result": postcondition_result,
        "freshness_bound_seconds": FRESHNESS_BOUND_SECONDS,
        "issued_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scope_of_claim": {"asserts": asserts, "does_not_assert": does_not_assert},
        "status": status,
    }
    if supersedes:
        receipt["supersedes"] = supersedes
    return seal_receipt(receipt, private_key, signer_key_id)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", help="Paystack transaction reference to refund")
    parser.add_argument("--amount", type=int, default=None, help="partial refund amount in kobo (default: full)")
    parser.add_argument("--out", default=None, help="write sealed receipt to this path (default: print to stdout)")
    args = parser.parse_args()

    secret_key = os.environ.get("PAYSTACK_SECRET_KEY")
    if not secret_key:
        print("error: set PAYSTACK_SECRET_KEY first (your sk_test_... key)", file=sys.stderr)
        return 2

    # For this demo run we generate a fresh keypair each time. In a real
    # deployment the signing key is provisioned once and kept stable so
    # verifiers can pin a public key — see pcheck/cli.py keygen.
    from pcheck.crypto import generate_keypair

    private_key, public_key = generate_keypair()
    client = PaystackClient(secret_key)

    try:
        sealed = run(args.reference, args.amount, client, private_key, "paystack-connector-demo-key")
    except PaystackError as exc:
        print(f"Paystack API error: {exc}", file=sys.stderr)
        return 1

    output = json.dumps(sealed, indent=2)
    if args.out:
        with open(args.out, "w") as f:
            f.write(output)
        print(f"receipt written to {args.out}")
    else:
        print(output)

    print(f"\npublic key to verify this receipt: {public_key}", file=sys.stderr)
    print(f"status: {sealed['status']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
