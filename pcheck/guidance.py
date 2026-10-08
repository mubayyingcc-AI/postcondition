"""
What each receipt status means and what a reader (human or agent) should
do next. Used by the MCP `explain_receipt_status` tool and by the public
receipt page, so both say the same thing.

tests/test_mcp.py asserts every status in RECEIPT_STATES has an entry
here, so adding a status without guidance fails the test suite.
"""

from __future__ import annotations

from typing import Optional

# tone: ok | warn | bad | neutral  (drives colour on the receipt page)
GUIDANCE: dict[str, dict[str, str]] = {
    "EXECUTED_AND_VERIFIED": {
        "tone": "ok",
        "headline": "The system of record confirmed the result.",
        "meaning": (
            "The action was submitted and, when checked, the authoritative system "
            "reported the expected outcome."
        ),
        "next_step": (
            "Treat the action as done, but only within what this receipt asserts. "
            "Read 'does not assert' before relying on anything else."
        ),
        "do_not": (
            "Do not assume anything outside the receipt's scope, such as that a "
            "customer was notified or that no other refund exists."
        ),
    },
    "EXECUTED_BUT_POSTCONDITION_FAILED": {
        "tone": "bad",
        "headline": "The action was submitted, but the expected result did not hold.",
        "meaning": (
            "The request reached the system of record, but it did not end in the "
            "state the action was meant to produce (for example, a refund that failed)."
        ),
        "next_step": (
            "Tell the user it did not complete. Investigate, and retry only through "
            "the provider's own safe path, or escalate to a person."
        ),
        "do_not": "Do not report success, and do not resubmit blindly.",
    },
    "COMPENSATION_REQUIRED": {
        "tone": "warn",
        "headline": "The action needs a corrective step.",
        "meaning": (
            "Something was applied only partly, or the provider flagged it for "
            "attention, so the end state is not clean."
        ),
        "next_step": "Route it to a person or a defined compensating action.",
        "do_not": "Do not retry blindly, and do not tell the user it succeeded.",
    },
    "CONFLICT_DETECTED": {
        "tone": "warn",
        "headline": "Something else changed the target in between.",
        "meaning": (
            "Another writer changed the same record between the check before and "
            "the check after, so the result cannot be attributed cleanly."
        ),
        "next_step": "Re-read the current state, re-evaluate the policy, then decide.",
        "do_not": "Do not act on the earlier state as if it were still current.",
    },
    "REJECTED_BY_POLICY": {
        "tone": "neutral",
        "headline": "The action was not submitted.",
        "meaning": (
            "A check failed before anything was sent, for example the transaction "
            "was never paid, so there was nothing to act on."
        ),
        "next_step": "Explain to the user why it was refused. Fix the precondition if appropriate.",
        "do_not": "Do not work around the refusal.",
    },
    "ALLOWED_NOT_EXECUTED": {
        "tone": "neutral",
        "headline": "The action was permitted but not submitted.",
        "meaning": "Policy allowed it, but it was never sent to the system of record.",
        "next_step": "If it is still wanted, re-check the current state, then submit.",
        "do_not": "Do not treat a permission as an outcome.",
    },
    "UNKNOWN_OUTCOME": {
        "tone": "warn",
        "headline": "The result is not established yet.",
        "meaning": (
            "The action was submitted, but the system of record had not reported a "
            "final result when this was checked (for example a refund still pending)."
        ),
        "next_step": (
            "Wait, then re-check. A re-check issues a new receipt that supersedes "
            "this one. Follow the newer receipt."
        ),
        "do_not": (
            "Do not report success or failure, and do not submit the action again "
            "while this is unresolved: that risks a duplicate."
        ),
    },
}


def guidance_for(status: object) -> Optional[dict[str, str]]:
    """Guidance for a status string, or None if the status is unknown."""
    return GUIDANCE.get(status) if isinstance(status, str) else None
