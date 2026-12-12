"""
Minimal Paystack API client — stdlib only (urllib.request), zero extra
dependencies, so this runs on a bare Python install with no pip
installs beyond what the rest of the repo already needs.

Endpoints used, confirmed against Paystack's public docs as of this
build (paystack.com/docs/api/transaction, paystack.com/docs/api/refund):

    POST /transaction/initialize     -- create a checkout session
    GET  /transaction/verify/:ref    -- read authoritative transaction state
    POST /refund                     -- submit a refund
    GET  /refund                     -- list refunds (used for our own
                                         idempotency check, since Paystack
                                         does not document a native
                                         Idempotency-Key header the way
                                         Stripe does)
    GET  /refund/:id                 -- fetch a single refund's state

IMPORTANT: this client has not been run against a live Paystack account
by the assistant that wrote it — there is no network access in that
environment. It was built from Paystack's public documentation. Treat
the first real run as the actual test, not this code's existence.
"""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request
from typing import Any, Optional

BASE_URL = "https://api.paystack.co"


class PaystackError(Exception):
    def __init__(self, status_code: int, body: dict[str, Any]):
        self.status_code = status_code
        self.body = body
        super().__init__(f"Paystack API error {status_code}: {body.get('message', body)}")

    @property
    def definitive_rejection(self) -> bool:
        """True only when Paystack clearly refused the request (4xx), so it did not take effect.

        Everything else is AMBIGUOUS for a write: a network failure (status 0), a timeout
        (408), a 5xx, or an unparseable success body can all happen after the provider has
        already acted. Callers must not treat an ambiguous failure as 'did not happen'.
        """
        return 400 <= self.status_code < 500 and self.status_code != 408

    @property
    def is_duplicate_refund(self) -> bool:
        """Observed live: 400 'A refund already exist for this transaction'."""
        message = str(self.body.get("message", "")).lower() if isinstance(self.body, dict) else ""
        return self.status_code == 400 and "already exist" in message


class PaystackClient:
    def __init__(self, secret_key: str):
        if not secret_key.startswith("sk_"):
            raise ValueError(
                "This looks like a public key (pk_...), not a secret key. "
                "The connector needs the secret key (sk_test_... or sk_live_...) "
                "for server-side calls."
            )
        self.secret_key = secret_key

    def _request(
        self, method: str, path: str, params: Optional[dict] = None, body: Optional[dict] = None
    ) -> dict[str, Any]:
        url = f"{BASE_URL}{path}"
        if params:
            query = "&".join(f"{k}={v}" for k, v in params.items() if v is not None)
            if query:
                url = f"{url}?{query}"

        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self.secret_key}")
        req.add_header("Content-Type", "application/json")
        req.add_header("Accept", "application/json")
        # Python's default urllib User-Agent ("Python-urllib/3.x") is a
        # known trigger for Cloudflare's Browser Integrity Check (error
        # 1010) — Paystack's API sits behind Cloudflare. Self-identifying
        # honestly (not spoofing a browser) is the correct fix, not a
        # workaround to hide anything.
        req.add_header("User-Agent", "Postcondition-Connector/0.1.0 (+https://github.com/mubayyingcc-AI/postcondition)")
        req.add_header("Accept", "application/json")
        # Paystack's API sits behind Cloudflare. Python's urllib default
        # User-Agent ("Python-urllib/3.x") is a well-known bot signature
        # that Cloudflare's Browser Integrity Check blocks outright
        # (error 1010), regardless of a valid API key. Identifying
        # ourselves properly isn't evading anything — it's just what a
        # correctly-behaved API client does.
        req.add_header(
            "User-Agent",
            "postcondition-connector/0.1.0 (+https://github.com/mubayyingcc-AI/postcondition)",
        )

        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw_ok = resp.read()
            try:
                parsed = json.loads(raw_ok.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                # A 2xx we cannot read. For a write this is ambiguous, not a success.
                raise PaystackError(
                    resp.status if hasattr(resp, "status") else 200,
                    {"message": f"unparseable success response: {raw_ok[:200]!r}"},
                )
            if not isinstance(parsed, dict):
                raise PaystackError(200, {"message": "success response was not a JSON object"})
            return parsed
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            content_type = exc.headers.get("Content-Type", "") if exc.headers else ""
            try:
                error_body = json.loads(raw.decode("utf-8")) if raw else {}
            except (json.JSONDecodeError, UnicodeDecodeError):
                # Paystack (or something in front of it — a proxy, a WAF,
                # a captive portal) returned a non-JSON or empty error
                # body. Surface everything we have rather than crashing
                # blind — this is exactly the failure mode this connector
                # exists to report honestly instead of hiding.
                error_body = {
                    "message": (
                        f"non-JSON error response (status {exc.code}, "
                        f"content-type '{content_type}'): "
                        f"{raw[:500]!r}" if raw else "(empty response body)"
                    )
                }
            raise PaystackError(exc.code, error_body) from exc
        except urllib.error.URLError as exc:
            # DNS failure, connection refused, TLS error, no route, etc.
            raise PaystackError(0, {"message": f"could not reach Paystack: {exc.reason}"}) from exc
        except (socket.timeout, TimeoutError, ConnectionError, OSError) as exc:
            # A read timeout or a connection reset mid-response is NOT wrapped in URLError and
            # used to escape as a raw exception. For a write it may have happened or not.
            raise PaystackError(0, {"message": f"connection failed or timed out: {exc!r}"}) from exc

    # ---- Transactions ----

    def initialize_transaction(self, email: str, amount_kobo: int) -> dict[str, Any]:
        """Create a checkout session. amount_kobo is in the smallest currency
        unit (kobo for NGN: ₦100 = 10000)."""
        return self._request(
            "POST", "/transaction/initialize", body={"email": email, "amount": amount_kobo}
        )

    def verify_transaction(self, reference: str) -> dict[str, Any]:
        """Authoritative read of a transaction's current state. This is our
        SNAPSHOT and (called again later) CONFIRM step."""
        return self._request("GET", f"/transaction/verify/{reference}")

    # ---- Refunds ----

    def list_refunds_for_transaction(self, reference: str) -> list[dict[str, Any]]:
        """Our own idempotency guard: list refunds and filter client-side by
        transaction reference.

        Confirmed against a real response (2026-09-27): each refund object
        has `transaction` set to the transaction's *numeric ID* (e.g.
        6599191638), NOT the reference string — and separately carries
        `transaction_reference` (e.g. "T229827652905019"), which IS the
        string we're given. The original assumption (that `transaction`
        was either the reference itself or a dict containing one) was
        wrong on both counts; this is what a live run against the real
        API is for."""
        # Paged: the list is newest-first, 50 per page. Reading only page 1 would miss an older
        # refund on a busy account and let a duplicate be attempted. `meta.pageCount` is the
        # field the live API returns (observed). Capped so a bad response cannot loop forever.
        found: list[dict[str, Any]] = []
        page, page_count = 1, 1
        while page <= page_count and page <= 40:
            result = self._request("GET", "/refund", params={"perPage": 50, "page": page})
            data = result.get("data")
            if not isinstance(data, list):
                raise PaystackError(200, {"message": "refund list response had no 'data' list"})
            found.extend(r for r in data if isinstance(r, dict) and r.get("transaction_reference") == reference)
            meta = result.get("meta") if isinstance(result.get("meta"), dict) else {}
            pc = meta.get("pageCount")
            page_count = pc if isinstance(pc, int) and pc >= 1 else 1
            page += 1
        return found

    def create_refund(self, reference: str, amount_kobo: Optional[int] = None) -> dict[str, Any]:
        body: dict[str, Any] = {"transaction": reference}
        if amount_kobo is not None:
            body["amount"] = amount_kobo
        return self._request("POST", "/refund", body=body)

    def fetch_refund(self, refund_id: str) -> dict[str, Any]:
        return self._request("GET", f"/refund/{refund_id}")
