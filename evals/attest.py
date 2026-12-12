"""
Reviewer attestations: how this evidence can become independent.

A reviewer runs the harness on THEIR OWN machine. If they get the same results digest as the
pack, they sign that digest (Ed25519) with a key they control and state whether they ran it
themselves. The signed file is committed to evals/attestations/. The pack builder verifies
each file against the current results digest and lists it.

What an attestation does and does not show: the signature proves the holder of that key made the
statement about that exact digest. It does not prove who the key belongs to; the reviewer's name
and organisation are whatever they declared. A reader should check that against a source they trust
(for example, the reviewer publishing the same public key on their own site).
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

from pcheck.crypto import public_from_private, sign_bytes, verify_bytes


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def create_attestation(*, private_key: str, results_digest: str, source_fingerprint: str | None, name: str,
                       organisation: str, statement: str, ran_independently: bool,
                       environment: dict[str, str] | None = None) -> dict[str, Any]:
    body = {
        "attestation_version": "1.0",
        "results_digest": results_digest,
        "source_fingerprint": source_fingerprint,
        "reviewer": {"name": name, "organisation": organisation},
        "ran_independently": bool(ran_independently),
        "statement": statement,
        "attested_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "reviewer_environment": environment or {},
        "public_key": public_from_private(private_key),
    }
    return {**body, "signature": sign_bytes(private_key, _canonical(body))}


def verify_attestation(att: Any, expected_results_digest: str) -> dict[str, Any]:
    reasons: list[str] = []
    if not isinstance(att, dict):
        return {"valid": False, "reasons": ["not a JSON object"]}
    body = {k: v for k, v in att.items() if k != "signature"}
    sig, pub = att.get("signature"), att.get("public_key")
    if not isinstance(sig, str) or not isinstance(pub, str) or not verify_bytes(pub, _canonical(body), sig):
        reasons.append("signature does not verify against the embedded public key")
    if att.get("results_digest") != expected_results_digest:
        reasons.append("attests a different results digest (different source code or different results)")
    return {"valid": not reasons, "reasons": reasons}


def load_attestations(directory: Path, expected_results_digest: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not directory.is_dir():
        return out
    for path in sorted(directory.glob("*.json")):
        try:
            att = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            out.append({"file": path.name, "reviewer": {}, "ran_independently": False, "statement": "(unreadable file)",
                        "verification": {"valid": False, "reasons": ["file is not valid JSON"]}})
            continue
        reviewer = att.get("reviewer") if isinstance(att, dict) and isinstance(att.get("reviewer"), dict) else {}
        out.append({
            "file": path.name,
            "reviewer": reviewer,
            "ran_independently": bool(isinstance(att, dict) and att.get("ran_independently")),
            "statement": att.get("statement", "") if isinstance(att, dict) else "",
            "public_key": att.get("public_key") if isinstance(att, dict) else None,
            "attested_at": att.get("attested_at") if isinstance(att, dict) else None,
            "verification": verify_attestation(att, expected_results_digest),
            "signed": att,
        })
    return out
