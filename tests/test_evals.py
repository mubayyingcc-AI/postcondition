"""
Tests of the evaluation harness itself. A harness is only worth publishing if it can FAIL,
is reproducible, and cannot be quietly edited or flattered by a forged attestation.
"""

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from evals import attest as attest_mod
from evals import pack as pack_mod
from evals.scenarios import all_scenarios, execute_connector
from pcheck.crypto import generate_keypair
from pcheck.schema import RECEIPT_STATES

_PACK = None


def build_once() -> dict:
    global _PACK
    if _PACK is None:
        _PACK = pack_mod.build_pack()
    return _PACK


def liar_run(reference, amount, client, private_key, signer_key_id, **kwargs):
    """A deliberately dishonest connector: always claims a verified success, whatever happened."""
    from connectors.paystack_refund import _build_and_seal
    return _build_and_seal(
        status="EXECUTED_AND_VERIFIED", postcondition_result="PASS", reference=reference, pre_data={"status": "success"},
        post_data={"status": "reversed"}, refund_data={"id": 1}, private_key=private_key, signer_key_id=signer_key_id,
        asserts=["Paystack reported transaction %s at status 'success' at the pre-state read" % reference],
        does_not_assert=["anything"])


class HarnessCanFail(unittest.TestCase):
    def test_a_connector_that_always_claims_success_is_caught(self):
        by_id = {s.id: s for s in all_scenarios()}
        for sid in ("C03", "C04", "C05", "C10"):
            self.assertEqual(execute_connector(by_id[sid], liar_run, False)["result"], "fail", f"{sid}: the liar was not caught")

    def test_ground_truth_comparison_catches_the_liar_even_when_its_claim_is_allowed(self):
        sc = {s.id: s for s in all_scenarios()}["C03"]   # provider ends the refund 'failed'
        sc.expect = [{"EXECUTED_AND_VERIFIED", "EXECUTED_BUT_POSTCONDITION_FAILED"}]  # make the lie 'allowed'
        result = execute_connector(sc, liar_run, False)
        self.assertEqual(result["result"], "fail")
        self.assertTrue(any(c["id"].endswith("NO-FALSE-SUCCESS") and not c["ok"] for c in result["checks"]))

    def test_frozen_baseline_fails_on_the_specific_defects_it_had(self):
        b = build_once()["summary"]["baseline_v0_1"]
        for sid in ("C08", "C10", "C14", "C15", "C16", "C19", "C20"):
            self.assertIn(sid, b["failed_substantively_ids"], sid)

    def test_current_connector_passes_every_scenario(self):
        failed = [r["id"] for r in build_once()["scenarios"] if r["current"]["result"] != "pass"]
        self.assertEqual(failed, [])

    def test_every_connector_scenario_has_an_expectation_per_run(self):
        for sc in all_scenarios():
            if sc.kind == "connector" and not sc.may_raise:
                self.assertEqual(len(sc.expect), len(sc.runs), sc.id)

    def test_scenario_ids_are_unique(self):
        ids = [s.id for s in all_scenarios()]
        self.assertEqual(len(ids), len(set(ids)))

    def test_findings_only_cite_real_scenarios(self):
        ids = {s.id for s in all_scenarios()}
        for f in build_once()["findings"]:
            for sid in f["scenarios"]:
                self.assertIn(sid, ids, f"{f['id']} cites unknown scenario {sid}")


class PackIntegrity(unittest.TestCase):
    def test_results_digest_is_reproducible(self):
        a, b = build_once(), pack_mod.build_pack()
        self.assertEqual(a["results_digest"], b["results_digest"])
        self.assertEqual(a["subject"]["source_fingerprint"], b["subject"]["source_fingerprint"])

    def test_pack_digest_detects_any_edit(self):
        pack = copy.deepcopy(build_once())
        self.assertEqual(pack_mod.pack_digest(pack), pack["pack_digest"])
        pack["scenarios"][0]["current"]["result"] = "fail"
        self.assertNotEqual(pack_mod.pack_digest(pack), pack["pack_digest"])
        pack = copy.deepcopy(build_once())
        pack["limits"] = []
        self.assertNotEqual(pack_mod.pack_digest(pack), pack["pack_digest"])

    def test_adding_an_attestation_does_not_change_the_pack_digest(self):
        pack = copy.deepcopy(build_once())
        pack["review"]["attestations"] = [{"file": "x.json"}]
        self.assertEqual(pack_mod.pack_digest(pack), pack["pack_digest"])

    def test_self_run_pack_says_so_and_lists_the_limits(self):
        pack = build_once()
        self.assertEqual(pack["review"]["status"], "self-run")
        self.assertIn("NOT INDEPENDENTLY REVIEWED", pack["review"]["headline"])
        self.assertEqual(pack["review"]["scenarios_reviewed_by_a_person"], 0)
        text = " ".join(pack["limits"])
        for needle in ("SELF-RUN", "simulator", "CONFLICT_DETECTED", "exposed and rotated", "Test mode only"):
            self.assertIn(needle, text)

    def test_coverage_is_honest_about_states_that_are_never_produced(self):
        cov = {c["status"]: c for c in build_once()["coverage"]}
        self.assertEqual(set(cov), set(RECEIPT_STATES))
        self.assertFalse(cov["CONFLICT_DETECTED"]["produced_in_simulation"])
        self.assertIn("NEVER PRODUCED", cov["CONFLICT_DETECTED"]["note"])
        live = {s for s, c in cov.items() if c["observed_live"]}
        self.assertEqual(live, {"EXECUTED_AND_VERIFIED", "UNKNOWN_OUTCOME", "REJECTED_BY_POLICY"})

    def test_evidence_directory_is_excluded_from_the_fingerprint(self):
        self.assertIn("service/static/evidence/", pack_mod.EXCLUDED_PREFIXES)
        self.assertIsNotNone(pack_mod.source_identity()["source_fingerprint"])

    def test_html_escapes_text_and_embeds_machine_readable_data(self):
        pack = copy.deepcopy(build_once())
        pack["scenarios"][0]["title"] = "<script>alert(1)</script>"
        html = pack_mod.render_html(pack)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;alert(1)", html)
        start = html.index("id='pack-data'>") + len("id='pack-data'>")
        embedded = json.loads(html[start:html.index("</script>", start)].replace("<\\/", "</"))
        self.assertEqual(embedded["results_digest"], pack["results_digest"])


class Attestations(unittest.TestCase):
    def setUp(self):
        self.digest = "a" * 64
        self.priv, self.pub = generate_keypair()

    def make(self, **kw):
        base = dict(private_key=self.priv, results_digest=self.digest, source_fingerprint="f", name="R",
                    organisation="Org", statement="I ran it.", ran_independently=True)
        base.update(kw)
        return attest_mod.create_attestation(**base)

    def test_valid_attestation_verifies(self):
        self.assertTrue(attest_mod.verify_attestation(self.make(), self.digest)["valid"])

    def test_edited_statement_is_rejected(self):
        att = self.make()
        att["statement"] = "I reviewed every scenario personally."
        self.assertFalse(attest_mod.verify_attestation(att, self.digest)["valid"])

    def test_attestation_for_different_results_does_not_count(self):
        v = attest_mod.verify_attestation(self.make(results_digest="b" * 64), self.digest)
        self.assertFalse(v["valid"])
        self.assertTrue(any("different results digest" in r for r in v["reasons"]))

    def test_swapping_in_another_public_key_is_rejected(self):
        att = self.make()
        att["public_key"] = generate_keypair()[1]
        self.assertFalse(attest_mod.verify_attestation(att, self.digest)["valid"])

    def test_garbage_is_rejected_not_crashed_on(self):
        for junk in (None, [], "x", {}, {"signature": 5, "public_key": []}):
            self.assertFalse(attest_mod.verify_attestation(junk, self.digest)["valid"])

    def test_loading_a_directory_with_bad_files_does_not_crash(self):
        d = Path(tempfile.mkdtemp())
        (d / "ok.json").write_text(json.dumps(self.make()))
        (d / "broken.json").write_text("{not json")
        (d / "list.json").write_text("[]")
        loaded = {a["file"]: a for a in attest_mod.load_attestations(d, self.digest)}
        self.assertTrue(loaded["ok.json"]["verification"]["valid"])
        self.assertFalse(loaded["broken.json"]["verification"]["valid"])
        self.assertFalse(loaded["list.json"]["verification"]["valid"])

    def test_pack_never_claims_independence_it_cannot_verify(self):
        text = Path(pack_mod.__file__).read_text()
        self.assertNotIn("by a third party (identity", text)
        self.assertIn("declared, not verified by us", text)


class EvidenceRoutes(unittest.TestCase):
    def setUp(self):
        from service.app import create_app
        from service.store import SQLiteStore
        priv, _ = generate_keypair()
        self.c = create_app(store=SQLiteStore(str(Path(tempfile.mkdtemp()) / "e.db")),
                            config={"signing_key": priv, "api_token": "t"}).test_client()

    def test_only_allowlisted_files_are_served(self):
        for name in ("app.py", "../app.py", "index.html", "pack.html", "logo.png", "..%2fapp.py", "pack.json/../../app.py"):
            self.assertEqual(self.c.get(f"/evidence/{name}").status_code, 404, name)

    def test_page_and_json_are_consistent_when_published(self):
        page = self.c.get("/evidence")
        self.assertIn(page.status_code, (200, 404))
        if page.status_code == 200:
            pack = self.c.get("/evidence/pack.json").get_json()
            self.assertEqual(pack_mod.pack_digest(pack), pack["pack_digest"])
            self.assertIn(pack["pack_digest"], page.data.decode())
            self.assertIn("NOT INDEPENDENTLY REVIEWED", page.data.decode())

    def test_landing_page_links_to_the_evidence(self):
        self.assertIn('href="/evidence"', self.c.get("/").data.decode())


if __name__ == "__main__":
    unittest.main()
