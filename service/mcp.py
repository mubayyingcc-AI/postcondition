"""
Remote MCP server logic for Postcondition (Streamable HTTP transport,
stateless, plain JSON responses; no sessions, no server-initiated streams).

Public and authless on purpose: verifying a receipt needs no secret, so an
agent builder can add it with just a URL. Nothing here can issue a receipt.

Tools:
  verify_receipt          check a receipt's signature and say what it means
  explain_receipt_status  what a status means and what to do next
  get_signing_keys        public keys this service signs with

An invalid signature is a normal answer (valid=false), not a tool error.
isError is reserved for malformed calls.

HONESTY NOTE: written from the MCP specification and exercised by
tests/test_mcp.py. It has not yet been tried against a real client such as
Claude, Cursor or MCP Inspector; the first real connection is its real test.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Optional

from pcheck.binding import binding_errors
from pcheck.crypto import verify_receipt
from pcheck.guidance import GUIDANCE, guidance_for

SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
SERVER_INFO = {"name": "postcondition", "title": "Postcondition", "version": "0.2.0"}

INSTRUCTIONS = (
    "Postcondition verifies signed receipts that record what a system of record "
    "actually confirmed after an AI agent acted. Before trusting an agent's claim "
    "that an action succeeded, call verify_receipt on its receipt. A valid "
    "signature proves the receipt is unaltered, not that the underlying fact is "
    "still true, so always read what the receipt does not assert. For any status, "
    "call explain_receipt_status to learn the safe next step. UNKNOWN_OUTCOME "
    "means: do not retry the action and do not report success or failure."
)

TOOLS: list[dict[str, Any]] = [
    {
        "name": "verify_receipt",
        "title": "Verify a Postcondition receipt",
        "description": (
            "Check the Ed25519 signature and schema of a Postcondition receipt. "
            "If public_key is omitted, the key this service publishes for the "
            "receipt's signer_key_id is used. Returns valid true/false, the "
            "recorded status, what the status means, and what the receipt does "
            "NOT assert. A valid result means the receipt is genuine and "
            "unaltered, not that the fact is still true now."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt": {"type": "object", "description": "The receipt JSON object."},
                "public_key": {
                    "type": "string",
                    "description": "Base64 Ed25519 public key of the expected signer. Optional.",
                },
                "expected_reference": {
                    "type": "string",
                    "description": (
                        "The transaction reference you are asking about. Strongly recommended: a genuine "
                        "receipt for a DIFFERENT transaction would otherwise verify. If given and the "
                        "receipt is for another transaction, valid is false."
                    ),
                },
            },
            "required": ["receipt"],
        },
        "annotations": {"readOnlyHint": True, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "explain_receipt_status",
        "title": "Explain a receipt status",
        "description": (
            "Given a receipt status (e.g. UNKNOWN_OUTCOME), return what it means, "
            "the safe next step, and what not to do. Use this to decide how an "
            "agent should proceed after reading a receipt."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {"type": "string", "enum": sorted(GUIDANCE), "description": "A receipt status."}
            },
            "required": ["status"],
        },
        "annotations": {"readOnlyHint": True, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "get_signing_keys",
        "title": "List signing keys",
        "description": "List the public Ed25519 keys this service signs receipts with.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True, "idempotentHint": True, "openWorldHint": False},
    },
]


def _result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _text(payload: Any, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}], "isError": is_error}


def _tool_verify(args: dict[str, Any], keys: dict[str, str]) -> dict[str, Any]:
    receipt = args.get("receipt")
    if not isinstance(receipt, dict):
        return _text({"error": "'receipt' must be a JSON object"}, True)
    public_key = args.get("public_key")
    if public_key is not None and not isinstance(public_key, str):
        return _text({"error": "'public_key' must be a string"}, True)

    key_source = "supplied"
    if not public_key:
        signer = receipt.get("signer_key_id")
        public_key = keys.get(signer) if isinstance(signer, str) else None
        key_source = "published"
        if not public_key:
            return _text(
                {
                    "valid": False,
                    "reasons": [
                        "no public_key supplied and signer_key_id is not a key this service publishes"
                    ],
                    "key_source": None,
                }
            )

    result = verify_receipt(receipt, public_key)
    valid, reasons = result.valid, list(result.reasons)
    expected = args.get("expected_reference")
    if expected is not None:
        if not isinstance(expected, str) or not expected:
            return _text({"error": "'expected_reference' must be a non-empty string"}, True)
        mismatch = binding_errors(receipt, expected, "refund")
        if mismatch:
            valid, reasons = False, reasons + mismatch
    payload: dict[str, Any] = {
        "valid": valid,
        "signature_valid": result.valid,
        "reasons": reasons,
        "key_source": key_source,
        "status": receipt.get("status") if isinstance(receipt.get("status"), str) else None,
    }
    g = guidance_for(receipt.get("status"))
    if valid and g:
        scope = receipt.get("scope_of_claim")
        payload["what_it_means"] = g["meaning"]
        payload["next_step"] = g["next_step"]
        payload["do_not"] = g["do_not"]
        payload["does_not_assert"] = scope.get("does_not_assert", []) if isinstance(scope, dict) else []
    payload["note"] = (
        "A valid signature means the receipt is unaltered and signed by that key. "
        "It does not mean the underlying fact is still true now."
    )
    return _text(payload)


def _tool_explain(args: dict[str, Any]) -> dict[str, Any]:
    g = guidance_for(args.get("status"))
    if not g:
        return _text({"error": "unknown status", "valid_statuses": sorted(GUIDANCE)}, True)
    return _text(
        {
            "status": args["status"],
            "headline": g["headline"],
            "meaning": g["meaning"],
            "next_step": g["next_step"],
            "do_not": g["do_not"],
        }
    )


def handle_message(msg: Any, published_keys: Callable[[], dict[str, str]]) -> Optional[dict[str, Any]]:
    """Handle one JSON-RPC message. Returns a response, or None for notifications/responses."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return _error(msg.get("id") if isinstance(msg, dict) else None, -32600, "Invalid Request")

    method = msg.get("method")
    if method is None:
        return None  # a response from the client; nothing to answer
    if not isinstance(method, str):
        return _error(msg.get("id"), -32600, "Invalid Request")
    if "id" not in msg:
        return None  # notification, e.g. notifications/initialized

    req_id = msg["id"]
    params = msg.get("params") or {}
    if not isinstance(params, dict):
        return _error(req_id, -32602, "params must be an object")

    if method == "initialize":
        requested = params.get("protocolVersion")
        version = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else SUPPORTED_PROTOCOL_VERSIONS[0]
        return _result(
            req_id,
            {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
                "instructions": INSTRUCTIONS,
            },
        )
    if method == "ping":
        return _result(req_id, {})
    if method == "tools/list":
        return _result(req_id, {"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            return _error(req_id, -32602, "arguments must be an object")
        if name == "verify_receipt":
            return _result(req_id, _tool_verify(args, published_keys()))
        if name == "explain_receipt_status":
            return _result(req_id, _tool_explain(args))
        if name == "get_signing_keys":
            keys = published_keys()
            return _result(
                req_id,
                _text({"keys": [{"key_id": k, "algorithm": "Ed25519", "public_key": v} for k, v in keys.items()]}),
            )
        return _error(req_id, -32602, f"Unknown tool: {name}")

    return _error(req_id, -32601, f"Method not found: {method}")
