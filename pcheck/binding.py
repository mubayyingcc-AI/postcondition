"""
Binding: does a receipt belong to the action the reader is asking about?

A valid signature only proves a receipt is genuine. It says nothing about
whether it is the receipt for THIS transaction. Without this check, a genuine
receipt for transaction A can be shown as proof for transaction B (replay).
The connector writes canonical_action_digest = action_digest(action, reference);
a reader who knows what they are asking about recomputes it and compares.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


def action_digest(action_type: str, reference: str) -> str:
    canonical = json.dumps(
        {"reference": reference, "action": action_type}, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def binding_errors(receipt: dict[str, Any], reference: str, action_type: str = "refund") -> list[str]:
    """Empty list means the receipt is for this action on this reference."""
    expected = action_digest(action_type, reference)
    actual = receipt.get("canonical_action_digest")
    if actual != expected:
        return [
            f"receipt is not for this {action_type} on reference {reference!r} "
            "(canonical_action_digest does not match); it may be a genuine receipt for a different transaction"
        ]
    return []
