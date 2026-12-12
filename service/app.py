"""
Postcondition hosted service.

Public (no auth):
    GET  /                      landing page + live verifier
    POST /v1/verify             verify a receipt (given key, or a key this service publishes)
    GET  /v1/keys               public keys this service signs with
    POST /mcp                   remote MCP server (verify_receipt, explain_receipt_status, get_signing_keys)
    GET  /r/<receipt_id>        shareable receipt page; re-verifies the signature on every view
    GET  /r/demo                a demo receipt page, signed with a public demo key
    GET  /v1/public/receipts/<receipt_id>   the same receipt as JSON, with verification result
    GET  /evidence              the evaluation evidence pack (HTML); also /evidence/pack.json and /evidence/pack.pdf
    GET  /healthz

Receipt pages are public to anyone holding the link. Ids are unguessable (128 random bits)
and there is no public listing, but a link shared is a receipt shared.

Authenticated (Authorization: Bearer $POSTCONDITION_API_TOKEN):
    POST /v1/paystack/refunds           run the Paystack refund connector, store + return a sealed receipt
    GET  /v1/receipts                   list recent receipts
    GET  /v1/receipts/<id>              fetch one
    POST /v1/receipts/<id>/recheck      re-read the provider, issue a NEW receipt that supersedes this one

Signed by Paystack (x-paystack-signature, HMAC-SHA512 of the raw body):
    POST /webhooks/paystack     refund events; rechecks the latest UNKNOWN_OUTCOME receipt for that transaction

Configuration (environment):
    POSTCONDITION_SIGNING_KEY     base64 raw Ed25519 private key (python -m pcheck.cli keygen)
    POSTCONDITION_SIGNING_KEY_ID  label for that key, e.g. pc-2026-09
    POSTCONDITION_API_TOKEN       bearer token for the authenticated endpoints
    PAYSTACK_SECRET_KEY           sk_test_... (or sk_live_... later)
    DATABASE_URL                  postgres://... on Railway; omit locally for SQLite
    POSTCONDITION_POLL_SECONDS    how long a refund request waits for the provider (default 25)

Fail-closed: endpoints that need a setting that is missing return 503
instead of quietly using a default.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from pathlib import Path
from typing import Any, Callable, Optional

from flask import Flask, Response, jsonify, render_template, request, send_from_directory
from werkzeug.middleware.proxy_fix import ProxyFix

from connectors.paystack_client import PaystackClient, PaystackError
from connectors.paystack_refund import run as run_refund
from pcheck.binding import binding_errors
from pcheck.crypto import public_from_private, verify_receipt
from pcheck.guidance import guidance_for
from service.mcp import handle_message
from service.store import make_store

STATIC_DIR = Path(__file__).parent / "static"
RECEIPT_ID_RE = re.compile(r"^pcr_[0-9a-f]{32}$")


def create_app(
    store=None,
    config: Optional[dict[str, Any]] = None,
    paystack_client_factory: Optional[Callable[[str], Any]] = None,
) -> Flask:
    cfg = {
        "signing_key": os.environ.get("POSTCONDITION_SIGNING_KEY"),
        "signing_key_id": os.environ.get("POSTCONDITION_SIGNING_KEY_ID", "pc-key-1"),
        "api_token": os.environ.get("POSTCONDITION_API_TOKEN"),
        "paystack_secret": os.environ.get("PAYSTACK_SECRET_KEY"),
        "poll_seconds": int(os.environ.get("POSTCONDITION_POLL_SECONDS", "25")),
    }
    cfg.update(config or {})
    store = store or make_store(os.environ.get("DATABASE_URL"))
    make_client = paystack_client_factory or PaystackClient

    app = Flask(__name__)
    # Railway terminates TLS in front of us; trust one proxy hop so generated absolute
    # URLs (Location header, og:image) are https and use the public host.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    app.config["MAX_CONTENT_LENGTH"] = 256 * 1024  # public endpoints; receipts are small

    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")

    # ---- helpers ----

    def published_keys() -> dict[str, str]:
        if not cfg["signing_key"]:
            return {}
        return {cfg["signing_key_id"]: public_from_private(cfg["signing_key"])}

    def unavailable(what: str):
        return jsonify({"error": f"{what} is not configured on this server"}), 503

    def authorized() -> Optional[tuple]:
        """Return an error response if the caller is not allowed, else None."""
        if not cfg["api_token"]:
            return unavailable("POSTCONDITION_API_TOKEN")
        header = request.headers.get("Authorization", "")
        supplied = header[7:] if header.startswith("Bearer ") else ""
        if not hmac.compare_digest(supplied.encode(), cfg["api_token"].encode()):
            return jsonify({"error": "missing or invalid bearer token"}), 401
        return None

    def issue(reference: str, amount_kobo: Optional[int], supersedes: Optional[str], poll_seconds: int,
              allow_submit: bool = True):
        client = make_client(cfg["paystack_secret"])
        receipt = run_refund(
            reference,
            amount_kobo,
            client,
            cfg["signing_key"],
            cfg["signing_key_id"],
            supersedes=supersedes,
            poll_seconds=poll_seconds,
            allow_submit=allow_submit,
        )
        store.save_receipt(receipt, reference)
        return receipt

    def need_signing_and_paystack():
        if not cfg["signing_key"]:
            return unavailable("POSTCONDITION_SIGNING_KEY")
        if not cfg["paystack_secret"]:
            return unavailable("PAYSTACK_SECRET_KEY")
        return None

    # ---- public ----

    def base_url() -> str:
        return request.url_root.rstrip("/")

    def parse_json_body() -> tuple[Any, bool]:
        """(value, parsed_ok). Never raises. A deeply nested body raises RecursionError, which is
        not a ValueError, so Flask's own get_json(silent=True) let it through as a 500."""
        try:
            return json.loads(request.get_data() or b""), True
        except (ValueError, RecursionError):  # JSONDecodeError and UnicodeDecodeError are ValueErrors
            return None, False

    def json_object_body() -> dict[str, Any]:
        value, ok = parse_json_body()
        return value if ok and isinstance(value, dict) else {}

    @app.get("/")
    def index():
        # Social-preview scrapers need an absolute og:image URL, so the page carries a
        # placeholder that is filled in with whatever host actually served it.
        return Response(index_html.replace("__BASE__", base_url()), mimetype="text/html")

    @app.after_request
    def cors_for_public_endpoints(resp):
        p = request.path
        if p == "/mcp" or p in ("/v1/verify", "/v1/keys") or p.startswith("/v1/public/"):
            resp.headers["Access-Control-Allow-Origin"] = "*"
            resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
            resp.headers["Access-Control-Allow-Headers"] = (
                "Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID"
            )
            resp.headers["Access-Control-Expose-Headers"] = "Mcp-Session-Id"
        return resp

    # ---- evaluation evidence pack (generated by `python -m evals run --out service/static/evidence`) ----

    evidence_dir = STATIC_DIR / "evidence"
    evidence_types = {"pack.json": "application/json", "pack.pdf": "application/pdf", "pack.sha256": "text/plain"}

    @app.get("/evidence", strict_slashes=False)
    def evidence_page():
        if not (evidence_dir / "pack.html").exists():
            return jsonify({"error": "no evidence pack has been published on this server"}), 404
        return send_from_directory(evidence_dir, "pack.html", mimetype="text/html")

    @app.get("/evidence/<name>")
    def evidence_file(name: str):
        # explicit allowlist: this must never become a file browser for service/static/
        if name not in evidence_types or not (evidence_dir / name).exists():
            return jsonify({"error": "not found"}), 404
        return send_from_directory(evidence_dir, name, mimetype=evidence_types[name])

    # ---- remote MCP server ----

    @app.route("/mcp", methods=["POST", "GET", "DELETE", "OPTIONS"])
    def mcp_endpoint():
        if request.method == "OPTIONS":
            return ("", 204)
        if request.method != "POST":
            resp = jsonify({"error": "This MCP server accepts POST only; it does not open server streams."})
            resp.status_code = 405
            resp.headers["Allow"] = "POST, OPTIONS"
            return resp
        body, parsed = parse_json_body()
        if not parsed:
            return jsonify({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}), 400
        if isinstance(body, list):
            if not body:
                return jsonify({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}), 400
            replies = [r for r in (handle_message(m, published_keys) for m in body) if r is not None]
            return (jsonify(replies), 200) if replies else ("", 202)
        reply = handle_message(body, published_keys)
        return ("", 202) if reply is None else jsonify(reply)

    # ---- shareable receipt pages ----

    def describe_receipt(receipt: dict[str, Any], key: Optional[str], demo: bool) -> dict[str, Any]:
        """Verify now and gather what the page and the JSON endpoint show."""
        if key:
            result = verify_receipt(receipt, key)
            state = ("demo_valid" if demo else "valid") if result.valid else "invalid"
            reasons = result.reasons
        else:
            state, reasons = "unknown_key", ["signer_key_id is not a key this service publishes"]
        scope = receipt.get("scope_of_claim") if isinstance(receipt.get("scope_of_claim"), dict) else {}
        status = receipt.get("status") if isinstance(receipt.get("status"), str) else None
        return {
            "state": state,
            "reasons": reasons,
            "status": status,
            "guidance": guidance_for(status),
            "asserts": [str(x) for x in scope.get("asserts", [])] if isinstance(scope.get("asserts"), list) else [],
            "does_not_assert": (
                [str(x) for x in scope.get("does_not_assert", [])] if isinstance(scope.get("does_not_assert"), list) else []
            ),
        }

    def lookup_public(receipt_id: str) -> Optional[dict[str, Any]]:
        if not RECEIPT_ID_RE.match(receipt_id):
            return None
        row = store.get_receipt(receipt_id)
        if not row:
            return None
        receipt = row["receipt"]
        signer = receipt.get("signer_key_id")
        key = published_keys().get(signer) if isinstance(signer, str) else None
        info = describe_receipt(receipt, key, demo=False)
        newer = store.find_superseding(receipt_id)
        info.update(receipt=receipt, public_key=key, superseded_by=newer["receipt_id"] if newer else None)
        return info

    def page_headers(resp):
        resp.headers["X-Robots-Tag"] = "noindex, nofollow"
        resp.headers["Cache-Control"] = "no-cache"
        return resp

    def render_receipt_page(info: dict[str, Any], json_url: Optional[str]):
        r = info["receipt"]
        sup = r.get("supersedes")
        html = render_template(
            "receipt.html",
            base=base_url(),
            state=info["state"],
            status=info["status"],
            guidance=info["guidance"],
            asserts=info["asserts"],
            does_not_assert=info["does_not_assert"],
            receipt_id=r.get("receipt_id"),
            action_type=r.get("action_type"),
            connector_id=r.get("connector_id"),
            issued_at=r.get("issued_at"),
            provider_operation_id=r.get("provider_operation_id"),
            signer_key_id=r.get("signer_key_id"),
            superseded_by=info.get("superseded_by"),
            supersedes=sup if isinstance(sup, str) and RECEIPT_ID_RE.match(sup) else None,
            public_key=info.get("public_key"),
            json_url=json_url,
        )
        return page_headers(Response(html, mimetype="text/html"))

    @app.get("/r/demo")
    def demo_receipt_page():
        receipt = json.loads((STATIC_DIR / "demo" / "receipt.json").read_text(encoding="utf-8"))
        key = (STATIC_DIR / "demo" / "public_key.txt").read_text(encoding="utf-8").strip()
        info = describe_receipt(receipt, key, demo=True)
        info.update(receipt=receipt, public_key=key, superseded_by=None)
        return render_receipt_page(info, json_url=None)

    @app.get("/r/<receipt_id>")
    def receipt_page(receipt_id: str):
        info = lookup_public(receipt_id)
        if not info:
            return page_headers(Response("No such receipt.", status=404, mimetype="text/plain"))
        return render_receipt_page(info, json_url=f"{base_url()}/v1/public/receipts/{receipt_id}")

    @app.get("/v1/public/receipts/<receipt_id>")
    def public_receipt_json(receipt_id: str):
        info = lookup_public(receipt_id)
        if not info:
            return jsonify({"error": "no such receipt"}), 404
        return jsonify(
            {
                "receipt": info["receipt"],
                "verification": {
                    "state": info["state"],
                    "valid": info["state"] == "valid",
                    "reasons": info["reasons"],
                    "public_key": info["public_key"],
                },
                "superseded_by": info["superseded_by"],
                "page_url": f"{base_url()}/r/{receipt_id}",
            }
        )

    @app.get("/<path:filename>")
    def static_asset(filename: str):
        # Narrow on purpose: only the specific logo files the page actually
        # references, not an open directory listing of service/static/.
        allowed = {"logo.png", "logo-mark.png", "logo-icon.png", "logo-lockup.png", "logo-full.png"}
        if filename not in allowed:
            return jsonify({"error": "not found"}), 404
        return send_from_directory(STATIC_DIR, filename)

    @app.get("/healthz")
    def healthz():
        return jsonify({"ok": True})

    @app.get("/v1/keys")
    def keys():
        return jsonify(
            {"keys": [{"key_id": k, "algorithm": "Ed25519", "public_key": v} for k, v in published_keys().items()]}
        )

    @app.post("/v1/verify")
    def verify():
        body = json_object_body()
        receipt = body.get("receipt")
        if not isinstance(receipt, dict):
            return jsonify({"error": "body must be JSON with a 'receipt' object"}), 400

        public_key = body.get("public_key")
        key_source = "supplied"
        if not public_key:
            signer = receipt.get("signer_key_id")
            public_key = published_keys().get(signer) if isinstance(signer, str) else None
            key_source = "published"
            if not public_key:
                return (
                    jsonify(
                        {
                            "valid": False,
                            "reasons": ["no public_key supplied and signer_key_id is not a key this service publishes"],
                        }
                    ),
                    200,
                )

        result = verify_receipt(receipt, public_key)
        valid, reasons = result.valid, list(result.reasons)
        expected = body.get("expected_reference")
        binds = None
        if expected is not None:
            if not isinstance(expected, str) or not expected:
                return jsonify({"error": "'expected_reference' must be a non-empty string"}), 400
            mismatch = binding_errors(receipt, expected, "refund")
            binds = not mismatch
            if mismatch:
                valid, reasons = False, reasons + mismatch
        return jsonify(
            {
                "valid": valid,
                "signature_valid": result.valid,
                "binds_to_expected_reference": binds,
                "reasons": reasons,
                "key_source": key_source,
                "status": receipt.get("status") if isinstance(receipt.get("status"), str) else None,
                "note": "A valid signature means the receipt is unaltered and signed by that key. "
                "Read scope_of_claim.does_not_assert for what it does not prove.",
            }
        )

    # ---- authenticated ----

    @app.post("/v1/paystack/refunds")
    def create_refund_receipt():
        denied = authorized() or need_signing_and_paystack()
        if denied:
            return denied
        body = json_object_body()
        reference = body.get("reference")
        if not isinstance(reference, str) or not reference:
            return jsonify({"error": "'reference' (Paystack transaction reference) is required"}), 400
        amount = body.get("amount_kobo")
        if amount is not None and not isinstance(amount, int):
            return jsonify({"error": "'amount_kobo' must be an integer"}), 400
        try:
            receipt = issue(reference, amount, None, cfg["poll_seconds"])
        except PaystackError as exc:
            return jsonify({"error": str(exc)}), 502
        resp = jsonify(receipt)
        resp.status_code = 201
        # Not in the body: extra body fields would be covered by the signature check.
        resp.headers["Location"] = f"{base_url()}/r/{receipt['receipt_id']}"
        return resp

    @app.get("/v1/receipts")
    def list_receipts():
        denied = authorized()
        if denied:
            return denied
        return jsonify({"receipts": store.list_receipts()})

    @app.get("/v1/receipts/<receipt_id>")
    def get_receipt(receipt_id: str):
        denied = authorized()
        if denied:
            return denied
        row = store.get_receipt(receipt_id)
        if not row:
            return jsonify({"error": "no such receipt"}), 404
        return jsonify(row["receipt"])

    @app.post("/v1/receipts/<receipt_id>/recheck")
    def recheck(receipt_id: str):
        denied = authorized() or need_signing_and_paystack()
        if denied:
            return denied
        row = store.get_receipt(receipt_id)
        if not row:
            return jsonify({"error": "no such receipt"}), 404
        latest = store.latest_for_reference(row["reference"])
        if latest and latest["receipt_id"] != receipt_id:
            return (
                jsonify({"error": "this receipt has already been superseded", "latest_receipt_id": latest["receipt_id"]}),
                409,
            )
        try:
            # A re-check only reads. It must never be able to submit a refund (allow_submit=False).
            receipt = issue(row["reference"], None, receipt_id, cfg["poll_seconds"], allow_submit=False)
        except PaystackError as exc:
            return jsonify({"error": str(exc)}), 502
        resp = jsonify(receipt)
        resp.status_code = 201
        resp.headers["Location"] = f"{base_url()}/r/{receipt['receipt_id']}"
        return resp

    # ---- Paystack webhook ----

    def paystack_signature_ok(raw: bytes) -> bool:
        secret = cfg["paystack_secret"]
        supplied = request.headers.get("x-paystack-signature", "")
        if not secret or not supplied:
            return False
        expected = hmac.new(secret.encode(), raw, hashlib.sha512).hexdigest()
        return hmac.compare_digest(expected, supplied)

    def reference_from_event(event: dict[str, Any]) -> Optional[str]:
        # Shape is taken from Paystack's API responses and docs, NOT confirmed against a
        # real delivered webhook yet. Every event is stored so the first real one can be
        # inspected and this function corrected, as happened with the refund list API.
        data = event.get("data") or {}
        ref = data.get("transaction_reference")
        if not ref and isinstance(data.get("transaction"), dict):
            ref = data["transaction"].get("reference")
        return ref if isinstance(ref, str) else None

    @app.post("/webhooks/paystack")
    def paystack_webhook():
        raw = request.get_data()
        valid = paystack_signature_ok(raw)
        store.save_event(raw.decode("utf-8", errors="replace"), valid)
        if not valid:
            return jsonify({"error": "invalid signature"}), 401

        try:
            event = json.loads(raw)
        except json.JSONDecodeError:
            return jsonify({"ok": True, "action": "ignored: not JSON"}), 200

        name = str(event.get("event", ""))
        reference = reference_from_event(event)
        if not name.startswith("refund.") or not reference:
            return jsonify({"ok": True, "action": "ignored"}), 200

        latest = store.latest_for_reference(reference)
        if not latest or latest["status"] != "UNKNOWN_OUTCOME":
            return jsonify({"ok": True, "action": "no open receipt for this transaction"}), 200
        if not cfg["signing_key"]:
            return jsonify({"ok": True, "action": "signing key not configured"}), 200

        try:
            # The event says something changed, so one read is enough; do not hold Paystack's request open.
            receipt = issue(reference, None, latest["receipt_id"], 0, allow_submit=False)
        except PaystackError as exc:
            return jsonify({"ok": True, "action": f"recheck failed: {exc}"}), 200
        return jsonify({"ok": True, "action": "rechecked", "receipt_id": receipt["receipt_id"], "status": receipt["status"]}), 200

    return app
