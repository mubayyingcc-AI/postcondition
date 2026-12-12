"""
Responses recorded from live Paystack TEST-mode runs during development
(2026-09-27 to 2026-09-28), replayed through the real HTTP client.

PROVENANCE, stated per item. Everything marked "verbatim" was copied from output the
operator pasted into the build conversation; it was not captured by an independent
tool. Personal and account identifiers (emails, integration ids, usernames, customer
codes) were removed, and only fields the client or connector reads were kept.
"""

# Verbatim (subset of fields) from `python -m connectors.inspect_refunds`, captured ~01:34Z on
# 2026-09-28: statuses at that moment were pending, processing, processed.
REFUND_LIST_REAL = {
    "status": True,
    "message": "Refunds retrieved",
    "data": [
        {
            "transaction": 6602030304, "id": 18452253, "domain": "test", "currency": "NGN",
            "amount": 5000, "status": "pending", "refunded_at": None,
            "customer_note": "Refund for transaction T756866731857535",
            "createdAt": "2026-09-28T01:30:27.000Z",
            "transaction_reference": "T756866731857535", "reason": "PENDING",
            "refund_type": "Full", "transaction_amount": 5000,
            "refund_channel": "Original Payment", "retriable": False,
        },
        {
            "transaction": 6602028259, "id": 18452239, "domain": "test", "currency": "NGN",
            "amount": 5000, "status": "processing", "refunded_at": None,
            "customer_note": "Refund for transaction T555041942716658",
            "createdAt": "2026-09-28T01:24:15.000Z",
            "transaction_reference": "T555041942716658", "reason": "PROCESSING",
            "refund_type": "Full", "transaction_amount": 5000,
            "refund_channel": "Original Payment", "retriable": False,
        },
        {
            "transaction": 6599191638, "id": 18443530, "domain": "test", "currency": "NGN",
            "amount": 5000, "status": "processed", "refunded_at": "2026-09-27T06:00:04.000Z",
            "customer_note": "Refund for transaction T229827652905019",
            "createdAt": "2026-09-27T05:43:34.000Z",
            "transaction_reference": "T229827652905019", "reason": "PROCESSED",
            "refund_type": "Full", "transaction_amount": 5000,
            "refund_channel": "Original Payment", "retriable": False,
        },
    ],
    "meta": {"total": 3, "skipped": 0, "perPage": 50, "page": 1, "pageCount": 1,
             "totalRetriable": 0, "partialAmountLeft": None},
}

# Verbatim from a later compact printout (id, reference, status) of the same three refunds, once
# the two newer ones had settled. Only these three fields were captured, not the full JSON.
FINAL_STATUS_PRINTOUT = [
    (18452253, "T756866731857535", "failed"),
    (18452239, "T555041942716658", "needs-attention"),
    (18443530, "T229827652905019", "processed"),
]

# Verbatim: the body Cloudflare returned (HTTP 403, text/plain) when the client sent
# Python's default User-Agent. This crashed the first client with a JSON decode error.
CLOUDFLARE_1010_BODY = b"error code: 1010\n"

# Verbatim fields from the operator's check of transaction T122424399173700.
# The surrounding envelope ({"status": true, "message": ...}) is RECONSTRUCTED.
ABANDONED_TRANSACTION_VERIFY = {
    "status": True,
    "message": "Verification successful",
    "data": {
        "reference": "T122424399173700",
        "status": "abandoned",
        "gateway_response": "Transaction declined. Please use the test card.",
        "paid_at": None,
        "channel": "card",
    },
}

# RECONSTRUCTED from the observed error text "Paystack API error 400: A refund already exist
# for this transaction"; the exact JSON envelope was not captured.
DUPLICATE_REFUND_ERROR = {"status": False, "message": "A refund already exist for this transaction"}

PROVENANCE = {
    "refund_list": "verbatim subset, identifiers removed; statuses as captured at ~01:34Z (pending/processing/processed)",
    "final_status_printout": "verbatim (id, reference, status) only; the full JSON was not captured at that point",
    "cloudflare_1010_body": "verbatim",
    "abandoned_transaction": "fields verbatim, envelope reconstructed",
    "duplicate_refund_error": "message verbatim from our own error output, JSON envelope reconstructed",
}
