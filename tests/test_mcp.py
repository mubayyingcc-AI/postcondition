"""
Tests for the two public surfaces: the remote MCP server (/mcp) and the
shareable receipt pages (/r/<id>, /v1/public/receipts/<id>).

They prove the server follows the MCP request/response shapes and that the
pages are honest (re-verify on view, escape hostile text, show supersession).
They do not prove a real MCP client (Claude, Cursor) connects; that needs a
live try.
"""

import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pcheck.crypto import generate_keypair, public_from_private, seal_receipt
from pcheck.guidance import GUIDANCE
from pcheck.schema import RECEIPT_STATES
from service.app import create_app
from service.store import SQLiteStore

TOKEN = "test-token"


class FakePaystack:
    refund_status = "none"

    def __init__(self, secret):
        pass

    def verify_transaction(self, reference):
        return {"data": {"status": "success", "reference": reference}}

    def list_refunds_for_transaction(self, reference):
        return [{"id": 9, "status": FakePaystack.refund_status}] if FakePaystack.refund_status != "none" else []

    def create_refund(self, reference, amount_kobo=None):
        FakePaystack.refund_status = "pending"
        return {"data": {"id": 9, "status": "pending"}}

    def fetch_refund(self, refund_id):
        return {"data": {"id": refund_id, "status": FakePaystack.refund_status}}


def rpc(method, params=None, req_id=1):
    msg = {"jsonrpc": "2.0", "method": method}
    if req_id is not None:
        msg["id"] = req_id
    if params is not None:
        msg["params"] = params
    return msg


class Base(unittest.TestCase):
    def setUp(self):
        FakePaystack.refund_status = "none"
        self.priv, self.pub = generate_keypair()
        self.store = SQLiteStore(os.path.join(tempfile.mkdtemp(), "t.db"))
        self.app = create_app(
            store=self.store,
            config={
                "signing_key": self.priv,
                "signing_key_id": "test-key",
                "api_token": TOKEN,
                "paystack_secret": "sk_test_fake",
                "poll_seconds": 0,
            },
            paystack_client_factory=FakePaystack,
        )
        self.c = self.app.test_client()
        self.auth = {"Authorization": f"Bearer {TOKEN}"}

    def issue(self, ref="T1"):
        return self.c.post("/v1/paystack/refunds", json={"reference": ref}, headers=self.auth)

    def call_tool(self, name, arguments):
        resp = self.c.post("/mcp", json=rpc("tools/call", {"name": name, "arguments": arguments}))
        self.assertEqual(resp.status_code, 200)
        return resp.get_json()["result"]


class GuidanceTests(unittest.TestCase):
    def test_every_status_has_guidance(self):
        self.assertEqual(set(GUIDANCE), set(RECEIPT_STATES))
        for status, g in GUIDANCE.items():
            for field in ("tone", "headline", "meaning", "next_step", "do_not"):
                self.assertTrue(g.get(field), f"{status}.{field}")
            self.assertIn(g["tone"], {"ok", "warn", "bad", "neutral"})

    def test_unknown_outcome_guidance_forbids_resubmitting(self):
        text = GUIDANCE["UNKNOWN_OUTCOME"]["do_not"].lower()
        self.assertIn("again", text)
        self.assertIn("duplicate", text)


class McpProtocolTests(Base):
    def test_initialize_negotiates_version_and_advertises_tools(self):
        r = self.c.post("/mcp", json=rpc("initialize", {"protocolVersion": "2025-03-26"})).get_json()["result"]
        self.assertEqual(r["protocolVersion"], "2025-03-26")
        self.assertEqual(r["serverInfo"]["name"], "postcondition")
        self.assertIn("tools", r["capabilities"])

    def test_initialize_with_unknown_version_falls_back_to_latest(self):
        r = self.c.post("/mcp", json=rpc("initialize", {"protocolVersion": "1999-01-01"})).get_json()["result"]
        self.assertEqual(r["protocolVersion"], "2025-06-18")

    def test_ping_and_tools_list(self):
        self.assertEqual(self.c.post("/mcp", json=rpc("ping")).get_json()["result"], {})
        tools = self.c.post("/mcp", json=rpc("tools/list")).get_json()["result"]["tools"]
        self.assertEqual({t["name"] for t in tools}, {"verify_receipt", "explain_receipt_status", "get_signing_keys"})
        for t in tools:
            self.assertEqual(t["inputSchema"]["type"], "object")

    def test_notifications_get_202_and_no_body(self):
        resp = self.c.post("/mcp", json=rpc("notifications/initialized", req_id=None))
        self.assertEqual(resp.status_code, 202)
        self.assertEqual(resp.data, b"")

    def test_unknown_method_and_unknown_tool_are_jsonrpc_errors(self):
        self.assertEqual(self.c.post("/mcp", json=rpc("nope")).get_json()["error"]["code"], -32601)
        resp = self.c.post("/mcp", json=rpc("tools/call", {"name": "nope", "arguments": {}}))
        self.assertEqual(resp.get_json()["error"]["code"], -32602)

    def test_bad_json_and_empty_batch(self):
        resp = self.c.post("/mcp", data=b"{not json", content_type="application/json")
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.get_json()["error"]["code"], -32700)
        self.assertEqual(self.c.post("/mcp", json=[]).status_code, 400)

    def test_batch_returns_only_responses_for_requests(self):
        resp = self.c.post("/mcp", json=[rpc("ping", req_id=1), rpc("notifications/initialized", req_id=None)])
        body = resp.get_json()
        self.assertEqual(len(body), 1)
        self.assertEqual(body[0]["id"], 1)

    def test_get_and_delete_are_405_not_500(self):
        for method in ("get", "delete"):
            resp = getattr(self.c, method)("/mcp")
            self.assertEqual(resp.status_code, 405)
            self.assertIn("POST", resp.headers["Allow"])

    def test_cors_preflight_and_headers(self):
        pre = self.c.options("/mcp", headers={"Origin": "https://example.com", "Access-Control-Request-Method": "POST"})
        self.assertIn(pre.status_code, (200, 204))
        self.assertEqual(pre.headers["Access-Control-Allow-Origin"], "*")
        post = self.c.post("/mcp", json=rpc("ping"))
        self.assertEqual(post.headers["Access-Control-Allow-Origin"], "*")

    def test_oversized_body_is_rejected(self):
        resp = self.c.post("/mcp", data=b"x" * (300 * 1024), content_type="application/json")
        self.assertEqual(resp.status_code, 413)


class McpToolTests(Base):
    def test_verify_valid_receipt_with_published_key(self):
        receipt = self.issue().get_json()
        res = self.call_tool("verify_receipt", {"receipt": receipt})
        self.assertFalse(res["isError"])
        out = json.loads(res["content"][0]["text"])
        self.assertTrue(out["valid"])
        self.assertEqual(out["key_source"], "published")
        self.assertEqual(out["status"], "UNKNOWN_OUTCOME")
        self.assertIn("duplicate", out["do_not"].lower())
        self.assertTrue(out["does_not_assert"])

    def test_tampered_receipt_is_a_normal_answer_not_a_tool_error(self):
        receipt = self.issue().get_json()
        receipt["status"] = "EXECUTED_AND_VERIFIED"
        res = self.call_tool("verify_receipt", {"receipt": receipt})
        self.assertFalse(res["isError"])
        self.assertFalse(json.loads(res["content"][0]["text"])["valid"])

    def test_supplied_key_is_used(self):
        priv, pub = generate_keypair()
        draft = {
            "receipt_version": "1.0", "receipt_id": "pcr_x", "tenant_id": "t", "connector_id": "c",
            "action_type": "refund", "canonical_action_digest": "sha256:" + "0" * 64, "policy_id": "p",
            "invariant_result": "PASS", "postcondition_result": "PASS", "issued_at": "2026-01-01T00:00:00Z",
            "scope_of_claim": {"asserts": ["a"], "does_not_assert": ["b"]}, "status": "EXECUTED_AND_VERIFIED",
        }
        sealed = seal_receipt(draft, priv, "someone-elses-key")
        out = json.loads(self.call_tool("verify_receipt", {"receipt": sealed, "public_key": pub})["content"][0]["text"])
        self.assertTrue(out["valid"])
        self.assertEqual(out["key_source"], "supplied")
        # without the key, an unknown signer must NOT verify
        out2 = json.loads(self.call_tool("verify_receipt", {"receipt": sealed})["content"][0]["text"])
        self.assertFalse(out2["valid"])

    def test_malformed_arguments_are_tool_errors(self):
        self.assertTrue(self.call_tool("verify_receipt", {})["isError"])
        self.assertTrue(self.call_tool("verify_receipt", {"receipt": "nope"})["isError"])
        self.assertTrue(self.call_tool("verify_receipt", {"receipt": {}, "public_key": 5})["isError"])

    def test_junk_receipts_never_crash_the_server(self):
        junk = [
            {"status": ["x"], "signer_key_id": ["y"], "signature": 5},
            {"signer_key_id": {"a": 1}},
            {"status": None, "scope_of_claim": []},
            {"scope_of_claim": {"asserts": 3, "does_not_assert": "x"}, "signer_key_id": "test-key", "signature": "!!"},
        ]
        for receipt in junk:
            resp = self.c.post("/mcp", json=rpc("tools/call", {"name": "verify_receipt", "arguments": {"receipt": receipt}}))
            self.assertEqual(resp.status_code, 200, receipt)
            resp = self.c.post("/v1/verify", json={"receipt": receipt})
            self.assertEqual(resp.status_code, 200, receipt)

    def test_explain_every_status_and_reject_unknown(self):
        for status in RECEIPT_STATES:
            res = self.call_tool("explain_receipt_status", {"status": status})
            self.assertFalse(res["isError"], status)
            self.assertEqual(json.loads(res["content"][0]["text"])["status"], status)
        self.assertTrue(self.call_tool("explain_receipt_status", {"status": "MADE_UP"})["isError"])
        self.assertTrue(self.call_tool("explain_receipt_status", {"status": ["x"]})["isError"])

    def test_get_signing_keys_publishes_public_key_only(self):
        res = self.call_tool("get_signing_keys", {})
        text = res["content"][0]["text"]
        self.assertIn(public_from_private(self.priv), text)
        self.assertNotIn(self.priv, text)


class ReceiptPageTests(Base):
    def test_page_for_issued_receipt(self):
        receipt = self.issue("T7").get_json()
        resp = self.c.get(f"/r/{receipt['receipt_id']}")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode()
        self.assertIn("Signature valid", html)
        self.assertIn("UNKNOWN_OUTCOME", html)
        self.assertIn("does not assert", html.lower())
        self.assertIn("noindex", resp.headers["X-Robots-Tag"])
        self.assertIn('content="noindex, nofollow"', html)

    def test_creating_a_receipt_returns_its_page_in_location_header(self):
        resp = self.issue("T8")
        rid = resp.get_json()["receipt_id"]
        self.assertTrue(resp.headers["Location"].endswith(f"/r/{rid}"))
        self.assertNotIn("receipt_url", resp.get_json())  # extra body fields would break the signature check

    def test_altered_stored_receipt_shows_signature_failure(self):
        rid = self.issue("T9").get_json()["receipt_id"]
        row = self.store.get_receipt(rid)["receipt"]
        row["status"] = "EXECUTED_AND_VERIFIED"
        self.store._conn.execute("UPDATE receipts SET receipt_json=? WHERE receipt_id=?", (json.dumps(row), rid))
        self.store._conn.commit()
        html = self.c.get(f"/r/{rid}").data.decode()
        self.assertIn("Signature does NOT match", html)
        self.assertNotIn("Signature valid", html)
        data = self.c.get(f"/v1/public/receipts/{rid}").get_json()
        self.assertFalse(data["verification"]["valid"])

    def test_hostile_receipt_text_is_escaped(self):
        draft = {
            "receipt_version": "1.0", "receipt_id": "pcr_" + "a" * 32, "tenant_id": "t",
            "connector_id": "<img src=x onerror=alert(1)>", "action_type": "refund",
            "canonical_action_digest": "sha256:" + "0" * 64, "policy_id": "p", "invariant_result": "PASS",
            "postcondition_result": "PASS", "issued_at": "2026-01-01T00:00:00Z",
            "scope_of_claim": {"asserts": ["<script>alert('x')</script>"], "does_not_assert": ["</li><b>bold</b>"]},
            "status": "EXECUTED_AND_VERIFIED",
        }
        sealed = seal_receipt(draft, self.priv, "test-key")
        self.store.save_receipt(sealed, "Thostile")
        html = self.c.get(f"/r/{sealed['receipt_id']}").data.decode()
        self.assertIn("Signature valid", html)
        self.assertNotIn("<script>alert", html)
        self.assertNotIn("<img src=x", html)
        self.assertNotIn("<b>bold</b>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_superseded_receipt_points_to_the_newer_one_and_back(self):
        first = self.issue("T10").get_json()
        FakePaystack.refund_status = "processed"
        second = self.c.post(f"/v1/receipts/{first['receipt_id']}/recheck", headers=self.auth).get_json()
        old_html = self.c.get(f"/r/{first['receipt_id']}").data.decode()
        self.assertIn("A newer receipt supersedes this one", old_html)
        self.assertIn(f"/r/{second['receipt_id']}", old_html)
        new_html = self.c.get(f"/r/{second['receipt_id']}").data.decode()
        self.assertNotIn("A newer receipt supersedes this one", new_html)
        self.assertIn(f"/r/{first['receipt_id']}", new_html)  # "re-checks an earlier one"
        self.assertEqual(self.c.get(f"/v1/public/receipts/{first['receipt_id']}").get_json()["superseded_by"], second["receipt_id"])

    def test_unknown_and_malformed_ids_are_404(self):
        self.assertEqual(self.c.get("/r/pcr_" + "0" * 32).status_code, 404)
        self.assertEqual(self.c.get("/r/not-an-id").status_code, 404)
        self.assertEqual(self.c.get("/r/../app.py").status_code, 404)
        self.assertEqual(self.c.get("/v1/public/receipts/' OR 1=1 --").status_code, 404)

    def test_there_is_no_public_listing(self):
        self.issue("T11")
        self.assertEqual(self.c.get("/r/").status_code, 404)
        self.assertEqual(self.c.get("/v1/public/receipts").status_code, 404)
        self.assertEqual(self.c.get("/v1/receipts").status_code, 401)

    def test_demo_page_is_clearly_labelled_and_valid(self):
        resp = self.c.get("/r/demo")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode()
        self.assertIn("Demo receipt", html)
        self.assertIn("not issued by this service", html)

    def test_public_json_is_cors_open_but_has_no_secrets(self):
        rid = self.issue("T12").get_json()["receipt_id"]
        resp = self.c.get(f"/v1/public/receipts/{rid}")
        self.assertEqual(resp.headers["Access-Control-Allow-Origin"], "*")
        self.assertTrue(resp.get_json()["verification"]["valid"])
        self.assertNotIn(self.priv, resp.data.decode())

    def test_landing_page_has_absolute_og_image_and_both_products(self):
        html = self.c.get("/").data.decode()
        self.assertNotIn("__BASE__", html)
        self.assertRegex(html, r'og:image" content="https?://[^"/]+/logo-full\.png"')
        self.assertIn("/mcp", html)
        self.assertIn("/r/demo", html)

    def test_forwarded_proto_gives_https_urls_behind_proxy(self):
        rid = self.issue("T13").get_json()["receipt_id"]
        resp = self.c.get(
            f"/v1/public/receipts/{rid}",
            headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": "example.up.railway.app"},
        )
        self.assertTrue(resp.get_json()["page_url"].startswith("https://example.up.railway.app/r/"))


if __name__ == "__main__":
    unittest.main()
