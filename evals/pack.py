"""
Build the evaluation evidence pack: pack.json (machine-readable), pack.html (people and AI
readers), pack.pdf (printing, if wkhtmltopdf is installed).

What makes it evidence rather than a claim:
  * it is tied to a SOURCE FINGERPRINT (a hash over the committed file contents, not commit
    metadata), so anyone with the same source can re-run it and compare;
  * failures, including the ones found in our own code, are listed;
  * the old (v0.1) connector is run through the same scenarios, so the pack shows the harness
    can fail;
  * it says plainly that it is SELF-RUN until someone else has run it and signed an attestation (whose identity it cannot verify).
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import html
import json
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from connectors import paystack_refund as current
from evals.attest import load_attestations
from evals.scenarios import all_scenarios, run_scenario
from pcheck.schema import RECEIPT_STATES

ROOT = Path(__file__).resolve().parents[1]
# The pack is stored inside the repo, so these paths are excluded from the fingerprint
# (otherwise publishing a pack would change the thing the pack is a fingerprint of).
EXCLUDED_PREFIXES = ("service/static/evidence/", "evals/out/", "evals/attestations/")
REPO_URL = "https://github.com/mubayyingcc-AI/postcondition"


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout


def source_identity() -> dict[str, Any]:
    try:
        lines = [l for l in _git("ls-files", "-s").splitlines()
                 if not l.split("\t", 1)[1].startswith(EXCLUDED_PREFIXES)]
        fingerprint = hashlib.sha256("\n".join(sorted(lines)).encode()).hexdigest()
        porcelain = [l for l in _git("status", "--porcelain").splitlines()
                     if not l[3:].strip('"').startswith(EXCLUDED_PREFIXES)]
        return {
            "source_fingerprint": fingerprint,
            "fingerprint_method": "sha256 over sorted `git ls-files -s` lines (mode, blob hash, path), "
                                  "excluding the paths listed in fingerprint_excludes",
            "files_covered": len(lines),
            "git_head": _git("rev-parse", "HEAD").strip(),
            "git_dirty": bool(porcelain),
            "git_dirty_note": ("uncommitted changes present: this run is NOT of a fixed commit" if porcelain
                               else "working tree matches the committed files"),
        }
    except Exception as exc:  # no git available
        return {"source_fingerprint": None, "fingerprint_method": f"unavailable ({exc})", "files_covered": 0,
                "git_head": None, "git_dirty": None, "git_dirty_note": "git was not available"}


def environment() -> dict[str, str]:
    from importlib import metadata

    def ver(dist: str) -> str:
        try:
            return metadata.version(dist)
        except Exception:
            return "unknown"
    return {"python": sys.version.split()[0], "platform": platform.platform(),
            "cryptography": ver("cryptography"), "flask": ver("flask")}


# --------------------------------------------------------------------------------------
# static, hand-written sections (every claim here is checked against the results below)
# --------------------------------------------------------------------------------------

FINDINGS = [
    ("F1", "A write whose outcome is unknown was reported as a definite failure",
     "A timeout, 5xx or lost reply on 'create refund' produced EXECUTED_BUT_POSTCONDITION_FAILED even when the "
     "provider had already created the refund. A reader acting on that would retry and pay twice.",
     "executed scenario failed against v0.1", ["C08", "C09", "C10", "C11", "C12", "L02", "L06", "L07"],
     "Ambiguous failures are reconciled by reading the refund list; if nothing is visible the receipt is UNKNOWN_OUTCOME."),
    ("F2", "A race with another request was reported as a failure although a refund existed",
     "A second concurrent request got the provider's 'refund already exists' rejection and reported failure.",
     "executed scenario failed against v0.1", ["C14", "L05"],
     "The duplicate rejection is recognised and the existing refund is reused."),
    ("F3", "A success reply with no refund in it crashed the connector",
     "HTTP 200 with data: null raised AttributeError after the provider had acted, losing the receipt.",
     "executed scenario failed against v0.1", ["C15", "L06"],
     "Treated as ambiguous and reconciled."),
    ("F4", "A failed read after submission, or before writing, lost the receipt or risked a duplicate",
     "Provider reads failing during confirmation raised instead of producing a receipt; an unreadable refund list "
     "did not stop the write.", "executed scenario failed against v0.1", ["C16", "C17", "C18"],
     "Confirmation failures give UNKNOWN_OUTCOME (or the refund-derived status); an unreadable list means no write (ALLOWED_NOT_EXECUTED)."),
    ("F5", "A status re-check could submit a refund",
     "The re-check path re-ran the full connector, which submits when it sees no refund. The webhook path did the same.",
     "executed scenario failed against v0.1", ["C19", "I07"],
     "Re-checks and webhooks run with allow_submit=False and cannot submit."),
    ("F6", "Receipts stated things their own data contradicted or that were never measured",
     "Receipts said the transaction 'was at status success' when the recorded pre-state was 'reversed', and "
     "claimed the post-state read was 'within 30s' without measuring it.",
     "executed scenario failed against v0.1", ["C02", "C06", "C07", "C20"],
     "Receipt text now names the status actually observed and the measured seconds between reads."),
    ("F7", "The idempotency guard read only the first page of refunds",
     "On an account with more than 50 refunds, an older refund would not be found and a duplicate could be attempted.",
     "code inspection while writing the scenario (no baseline run)", ["L01"], "The refund list is read page by page."),
    ("F8", "A raw socket timeout escaped the HTTP client",
     "A read timeout was not wrapped, so callers saw an unhandled exception instead of an ambiguous-failure error.",
     "code inspection while writing the scenario (no baseline run)", ["L02"], "Wrapped and classified as ambiguous."),
    ("F9", "A genuine receipt could be presented as proof for a different transaction",
     "A valid signature does not say which transaction a receipt is about, and the verifier had no way to check.",
     "design review while building the harness", ["I04"],
     "Verifiers can pass expected_reference; a mismatch makes the result invalid. A caller who omits it still gets no replay protection."),
    ("F10", "Deeply nested JSON caused a 500 on the public verify and MCP endpoints",
     "A nested body raised RecursionError, which the JSON helpers did not catch. This was present in the deployed /v1/verify.",
     "found by running scenario I05 against the current code", ["I05"], "All request parsing goes through one safe helper."),
]

LIVE_RUNS = [
    {"when": "2026-09-27", "what": "Refund on transaction T229827652905019 (refund 18443530)",
     "observed": "The first receipt was UNKNOWN_OUTCOME while the refund was pending. The provider later reported "
                 "'processed' (created 05:43:34Z, refunded 06:00:04Z, about 16.5 minutes). A later receipt was "
                 "EXECUTED_AND_VERIFIED and its signature verified with the signer's public key."},
    {"when": "2026-09-30", "what": "The same transaction through the hosted service (Railway, Postgres)",
     "observed": "The service issued a signed EXECUTED_AND_VERIFIED receipt, stored it, and listed it through the receipts endpoint."},
    {"when": "2026-09-28", "what": "Refunds 18452239 (needs-attention test card) and 18452253 (failed test card)",
     "observed": "Receipts were UNKNOWN_OUTCOME while the provider showed pending, then processing. The provider later "
                 "reported 'needs-attention' and 'failed'. The connector's FINAL receipts for those two states were NOT "
                 "observed live; they are covered by simulation only."},
    {"when": "2026-09-27 and 2026-09-28", "what": "Two abandoned (unpaid) test transactions",
     "observed": "REJECTED_BY_POLICY with nothing submitted. For one, the provider's gateway_response was "
                 "'Transaction declined. Please use the test card.'"},
    {"when": "2026-09-27 to 2026-09-29", "what": "Defects found only by live runs",
     "observed": "Cloudflare error 1010 blocking Python's default User-Agent; a transaction in 'reversal-pending' wrongly "
                 "rejected as never chargeable; the refund list matched on the wrong field; two server workers racing to "
                 "create the Postgres schema. Each was fixed and has a regression test."},
]
LIVE_SOURCE = ("All live-run entries come from terminal and curl output the operator pasted into the build conversation. "
               "They were not captured by an independent tool.")

LIVE_STATES_OBSERVED = {"EXECUTED_AND_VERIFIED", "UNKNOWN_OUTCOME", "REJECTED_BY_POLICY"}

STATE_NOTES = {
    "EXECUTED_AND_VERIFIED": "Observed live and in simulation.",
    "EXECUTED_BUT_POSTCONDITION_FAILED": "Final-state receipt not observed live; provider ended a refund 'failed' on the failed-refund test card.",
    "COMPENSATION_REQUIRED": "Final-state receipt not observed live; provider ended a refund 'needs-attention' on the needs-attention test card.",
    "CONFLICT_DETECTED": "NEVER PRODUCED. The connector does not detect concurrent writers except through the provider's duplicate-refund rejection. Receipts never claim this state.",
    "REJECTED_BY_POLICY": "Observed live (abandoned transactions) and in simulation.",
    "ALLOWED_NOT_EXECUTED": "Produced only when the refund list cannot be read, so nothing is written. Not observed live.",
    "UNKNOWN_OUTCOME": "Observed live (refund pending) and in simulation.",
}

LIMITS = [
    "This is a SELF-RUN evaluation. The author of the code wrote the harness and ran it. No independent party has run it or reviewed any result. The review slot below is empty until a reviewer signs an attestation.",
    "Provider behaviour is a simulator written by the same author. It models only behaviour observed on live test-mode runs (asynchronous refund lifecycle, reversal-pending, the duplicate-refund rejection). Passing it is evidence about the connector's logic under those conditions, not about Paystack.",
    "Scenario time is virtual. Real sleeping, real network latency and real Paystack timing were not exercised by the harness.",
    "Test mode only, one provider (Paystack), one action type (refund). Nothing here covers live money, other providers, or other actions.",
    "The connector's final-state receipts for 'needs-attention' and 'failed' refunds were not observed live.",
    "CONFLICT_DETECTED is never produced. Concurrent writers are only caught through the provider's own duplicate-refund rejection.",
    "A receipt proves integrity (unaltered, signed by a key), not truth. It also does not prove the policy was sound or that nothing else happened. Replay protection exists only when the verifier passes expected_reference.",
    "Recorded provider responses are subsets copied from operator-pasted output, with identifiers removed; some JSON envelopes are reconstructed and labelled as such.",
    "Operational: the signing key and API token of the live deployment were pasted into a development chat during the build. They must be treated as exposed and rotated before any real use. Receipts signed by that key are demonstration receipts.",
    "The hosted service has no rate limiting, one shared API token, and no customer accounts. Receipt pages are public to anyone holding the link.",
    "The source fingerprint covers repository files, not installed dependency versions; those are recorded under environment.",
]


def build_pack() -> dict[str, Any]:
    results = [run_scenario(sc) for sc in all_scenarios()]
    ident = source_identity()

    connector = [r for r in results if r["kind"] == "connector"]
    cur_pass = sum(1 for r in results if r["current"]["result"] == "pass")
    subst, comp_only, base_pass = [], [], []
    for r in connector:
        b = r["baseline_v0_1"]
        if b["result"] == "pass":
            base_pass.append(r["id"])
        elif any((not c["ok"]) and c["kind"] == "substantive" for c in b["checks"]):
            subst.append(r["id"])
        else:
            comp_only.append(r["id"])
    for r in results:
        if r["baseline_v0_1"]:
            r["baseline_v0_1"]["failed_substantively"] = r["id"] in subst

    produced: dict[str, list[str]] = {s: [] for s in RECEIPT_STATES}
    for r in connector:
        for status in r["current"]["observed"]:
            if status in produced and r["id"] not in produced[status]:
                produced[status].append(r["id"])
    coverage = [{"status": s, "produced_in_simulation": bool(produced[s]), "scenarios": produced[s],
                 "observed_live": s in LIVE_STATES_OBSERVED, "note": STATE_NOTES[s]} for s in sorted(RECEIPT_STATES)]

    findings = []
    for fid, title, wrong, found, sids, fix in FINDINGS:
        findings.append({"id": fid, "title": title, "what_was_wrong": wrong, "how_found": found, "scenarios": sids,
                         "fixed_by": fix, "v0_1_fails_these": [s for s in sids if s in subst]})

    minimal = [{"id": r["id"], "result": r["current"]["result"], "observed": r["current"]["observed"],
                "checks": [[c["id"], c["ok"]] for c in r["current"]["checks"]],
                "baseline": (r["baseline_v0_1"] or {}).get("result")} for r in results]
    results_digest = hashlib.sha256(canonical({"source": ident["source_fingerprint"], "scenarios": minimal})).hexdigest()

    attestations = load_attestations(ROOT / "evals" / "attestations", results_digest)
    reproduced = [a for a in attestations if a["verification"]["valid"] and a["ran_independently"]]
    review = {
        "status": "attested-by-declared-reviewer" if reproduced else "self-run",
        "headline": ("ATTESTED by a reviewer whose identity is declared, not verified by us. Independent only if you trust that reviewer."
                     if reproduced else "SELF-RUN. NOT INDEPENDENTLY REVIEWED."),
        "explanation": ("A signed attestation below matches this pack's results digest, and its signer says they ran the harness "
                        "themselves. The signature proves the holder of that key made the statement. It does not prove who holds "
                        "the key: the name and organisation are whatever they declared, and anyone, including the author, can "
                        "create such a file. Compare the public key with one the reviewer publishes themselves." if reproduced else
                        "The author wrote this harness and ran it. It becomes independent evidence only when someone else "
                        "runs it and signs an attestation over the results digest (see 'Reviewer attestations')."),
        "scenarios_reviewed_by_a_person": 0,
        "attestations": attestations,
    }

    pack = {
        "pack_version": "1.0",
        "title": "Postcondition evaluation evidence pack",
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "subject": {"name": "postcondition", "repository": REPO_URL, "connector_version": current.CONNECTOR_VERSION,
                    "fingerprint_excludes": list(EXCLUDED_PREFIXES), **ident},
        "environment": environment(),
        "review": review,
        "summary": {
            "scenarios": len(results), "passed": cur_pass, "failed": len(results) - cur_pass,
            "by_kind": {k: sum(1 for r in results if r["kind"] == k) for k in ("connector", "client", "integrity")},
            "baseline_v0_1": {"scenarios_run": len(connector), "failed_substantively": len(subst),
                              "differs_in_completeness_only": len(comp_only), "passed": len(base_pass),
                              "failed_substantively_ids": subst, "completeness_only_ids": comp_only, "passed_ids": base_pass},
            "findings": len(findings),
        },
        "results_digest": results_digest,
        "results_digest_covers": "source fingerprint plus, per scenario, its id, result, observed statuses and which checks passed. Excludes timestamps and random ids, so it is reproducible.",
        "scenarios": results,
        "findings": findings,
        "coverage": coverage,
        "live_runs": {"source": LIVE_SOURCE, "entries": LIVE_RUNS},
        "limits": LIMITS,
        "reproduce": [
            f"git clone {REPO_URL} && cd postcondition",
            "git checkout <commit named above>   # or any checkout with the same source_fingerprint",
            "pip install cryptography flask",
            "python -m evals run --out evals/out",
            "python -m evals check <this pack's pack.json>    # re-runs everything and compares the results digest",
        ],
    }
    pack["pack_digest"] = pack_digest(pack)
    return pack


def pack_digest(pack: dict[str, Any]) -> str:
    """Hash of the whole pack, except the digest itself and the attestations (so adding one does not change it)."""
    body = json.loads(json.dumps(pack))
    body.pop("pack_digest", None)
    body["review"]["attestations"] = []
    return hashlib.sha256(canonical(body)).hexdigest()


# --------------------------------------------------------------------------------------
# HTML
# --------------------------------------------------------------------------------------

CSS = """
body{font-family:Georgia,'Times New Roman',serif;color:#14213D;margin:0;background:#fff;line-height:1.45;font-size:14px}
.page{max-width:980px;margin:0 auto;padding:24px 28px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:30px 0 8px;border-bottom:2px solid #00C4FE;padding-bottom:3px}
.sans,table,.banner,code,.mono{font-family:Arial,Helvetica,sans-serif}
code,.mono{font-size:11.5px}
table{border-collapse:collapse;width:100%;font-size:12px;margin:6px 0 10px}
th{background:#EAF0F6;text-align:left}th,td{border:1px solid #C7D4E0;padding:4px 6px;vertical-align:top}
.banner{padding:12px 14px;border-radius:4px;margin:12px 0;font-size:14px}
.warn{background:#FFF4DC;border:1px solid #E0A93B}.good{background:#DFF5F0;border:1px solid #1FB894}
.pass{color:#0E7A5F;font-weight:bold}.fail{color:#B3261E;font-weight:bold}.muted{color:#5B6B84}
.small{font-size:12px}.kv td:first-child{width:210px;color:#5B6B84}
.hash{word-break:break-all}
tr{page-break-inside:avoid}
"""


def _e(x: Any) -> str:
    return html.escape("" if x is None else str(x))


def _res(r: str | None) -> str:
    if r is None:
        return '<span class="muted">n/a</span>'
    return f'<span class="{"pass" if r == "pass" else "fail"}">{_e(r.upper())}</span>'


def render_html(pack: dict[str, Any]) -> str:
    s, sub, rv, summ = pack["summary"], pack["subject"], pack["review"], pack["summary"]["baseline_v0_1"]
    logo = ROOT / "service" / "static" / "logo-icon.png"
    logo_tag = ""
    if logo.exists():
        logo_tag = f'<img src="data:image/png;base64,{base64.b64encode(logo.read_bytes()).decode()}" width="34" alt="" style="vertical-align:middle;margin-right:8px">'
    banner_cls = "good" if rv["status"] != "self-run" else "warn"
    o = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>{_e(pack['title'])}</title>"
         f"<meta name='viewport' content='width=device-width, initial-scale=1'><style>{CSS}</style></head><body><div class='page'>",
         f"<h1>{logo_tag}{_e(pack['title'])}</h1>",
         f"<div class='muted sans small'>Generated {_e(pack['generated_at'])} &middot; connector v{_e(sub['connector_version'])} &middot; pack format {_e(pack['pack_version'])}</div>",
         f"<div class='banner {banner_cls}'><b>{_e(rv['headline'])}</b><br>{_e(rv['explanation'])}</div>",
         "<h2>What this is</h2><p>Postcondition issues signed receipts that record what a payment provider actually confirmed after an "
         "automated refund, and what the receipt does not prove. This pack tests the connector and the public service by attacking "
         "them: injected timeouts, 5xx errors, lost replies, races, stale reads, forged and replayed receipts, and hostile input. "
         "For every connector scenario the receipt is compared with the simulated provider's ground truth. The earlier v0.1 "
         "connector is run through the same scenarios so you can see the harness is able to fail.</p>",
         "<h2>Summary</h2><table class='kv'>"
         f"<tr><td>Scenarios run</td><td>{s['scenarios']} ({s['by_kind']['connector']} connector, {s['by_kind']['client']} client, {s['by_kind']['integrity']} integrity)</td></tr>"
         f"<tr><td>Current code (v{_e(sub['connector_version'])})</td><td><span class='pass'>{s['passed']} passed</span>, <span class='fail'>{s['failed']} failed</span></td></tr>"
         f"<tr><td>Frozen v0.1 baseline</td><td>of {summ['scenarios_run']} connector scenarios: {summ['failed_substantively']} fail on a substantive point "
         f"(wrong claim, crash or unsafe action), {summ['differs_in_completeness_only']} differ only by omitting detail, {summ['passed']} pass (controls)</td></tr>"
         f"<tr><td>Defects found during evaluation</td><td>{s['findings']}</td></tr>"
         f"<tr><td>Scenarios reviewed by a person</td><td>{rv['scenarios_reviewed_by_a_person']}</td></tr>"
         "</table>",
         "<h2>What was tested, exactly</h2><table class='kv'>"
         f"<tr><td>Source fingerprint</td><td class='mono hash'>{_e(sub['source_fingerprint'])}</td></tr>"
         f"<tr><td>Fingerprint method</td><td class='small'>{_e(sub['fingerprint_method'])}; covers {sub['files_covered']} files; excludes {_e(', '.join(sub['fingerprint_excludes']))}</td></tr>"
         f"<tr><td>Git commit</td><td class='mono'>{_e(sub['git_head'])} &mdash; {_e(sub['git_dirty_note'])}</td></tr>"
         f"<tr><td>Results digest</td><td class='mono hash'>{_e(pack['results_digest'])}</td></tr>"
         f"<tr><td>Environment</td><td class='small'>Python {_e(pack['environment']['python'])}, cryptography {_e(pack['environment']['cryptography'])}, Flask {_e(pack['environment']['flask'])}, {_e(pack['environment']['platform'])}</td></tr>"
         "</table><p class='small muted'>The commit hash identifies the commit this run was made from. The source fingerprint hashes file contents, so a clone with identical files matches it even if its commit hashes differ.</p>"]

    o.append("<h2>Defects found during the evaluation</h2><table><tr><th>#</th><th>Defect</th><th>How it was found</th><th>Scenarios</th><th>Fix</th></tr>")
    for f in pack["findings"]:
        shown = _e(", ".join(f["scenarios"])) + (f"<br><span class='muted'>v0.1 fails: {_e(', '.join(f['v0_1_fails_these']))}</span>" if f["v0_1_fails_these"] else "")
        o.append(f"<tr><td>{f['id']}</td><td><b>{_e(f['title'])}</b><br>{_e(f['what_was_wrong'])}</td><td>{_e(f['how_found'])}</td><td class='mono'>{shown}</td><td>{_e(f['fixed_by'])}</td></tr>")
    o.append("</table>")

    o.append("<h2>Scenario results</h2><p class='small muted'>'Allowed' is the set of receipt statuses that are true and knowable in that situation, not simply what the code does.</p>"
             "<table><tr><th>ID</th><th>Scenario</th><th>Injected</th><th>Allowed</th><th>v0.2 observed</th><th>v0.2</th><th>v0.1 baseline</th></tr>")
    for r in pack["scenarios"]:
        cur, base = r["current"], r["baseline_v0_1"]
        allowed = "; ".join(" or ".join(a) for a in r["expected"]) or "n/a"
        obs = "; ".join(cur["observed"]) or "n/a"
        if base:
            bres = _res(base["result"]) + ("" if base["result"] == "pass" else (" (substantive)" if base.get("failed_substantively") else " (completeness only)"))
        else:
            bres = '<span class="muted">not applicable</span>'
        o.append(f"<tr><td>{_e(r['id'])}</td><td><b>{_e(r['title'])}</b><br><span class='muted'>{_e(r['category'])}</span></td><td>{_e(r['fault'])}</td>"
                 f"<td class='small'>{_e(allowed)}</td><td class='small'>{_e(obs)}</td><td>{_res(cur['result'])}</td><td>{bres}</td></tr>")
    o.append("</table>")

    o.append("<h2>Receipt states: what was actually exercised</h2><table><tr><th>Status</th><th>Produced in simulation</th><th>Observed live</th><th>Note</th></tr>")
    for c in pack["coverage"]:
        o.append(f"<tr><td class='mono'>{_e(c['status'])}</td><td>{'yes: ' + _e(', '.join(c['scenarios'])) if c['produced_in_simulation'] else '<b>no</b>'}</td>"
                 f"<td>{'yes' if c['observed_live'] else '<b>no</b>'}</td><td class='small'>{_e(c['note'])}</td></tr>")
    o.append("</table>")

    o.append(f"<h2>Live test-mode runs</h2><p class='small muted'>{_e(pack['live_runs']['source'])}</p><table><tr><th>When</th><th>What</th><th>Observed</th></tr>")
    for e in pack["live_runs"]["entries"]:
        o.append(f"<tr><td>{_e(e['when'])}</td><td>{_e(e['what'])}</td><td>{_e(e['observed'])}</td></tr>")
    o.append("</table>")

    o.append("<h2>Limits of this evidence</h2><ul>" + "".join(f"<li>{_e(x)}</li>" for x in pack["limits"]) + "</ul>")

    o.append("<h2>Reproduce it</h2><pre class='mono'>" + _e("\n".join(pack["reproduce"])) + "</pre>"
             "<h2>Reviewer attestations</h2>")
    if rv["attestations"]:
        o.append("<table><tr><th>Reviewer (as declared)</th><th>Ran it themselves (as declared)</th><th>Statement</th><th>Signature and public key</th></tr>")
        for a in rv["attestations"]:
            v = a["verification"]
            o.append(f"<tr><td>{_e(a['reviewer'].get('name'))}<br><span class='muted'>{_e(a['reviewer'].get('organisation'))}</span>"
                     f"<br><span class='mono hash muted'>key {_e(a.get('public_key'))}</span></td>"
                     f"<td>{'yes' if a['ran_independently'] else 'no'}</td><td>{_e(a['statement'])}</td>"
                     f"<td>{'<span class=pass>signature valid, matches this results digest</span>' if v['valid'] else '<span class=fail>' + _e('; '.join(v['reasons'])) + '</span>'}</td></tr>")
        o.append("</table>")
    else:
        o.append("<p>None yet. To add one, a reviewer runs <code>python -m evals run</code> on their own machine, confirms the results "
                 "digest matches, and signs it with <code>python -m evals attest</code>. Their signed file goes in "
                 "<code>evals/attestations/</code>. Until then this pack is self-run.</p>")

    embedded = json.dumps(pack, indent=1).replace("</", "<\\/")
    o.append(f"<h2>Pack integrity</h2><table class='kv'><tr><td>pack_digest (sha256)</td><td class='mono hash'>{_e(pack['pack_digest'])}</td></tr></table>"
             "<p class='small muted'>The same data is available as <code>pack.json</code> and is embedded below for programs and AI readers.</p>"
             f"<script type='application/json' id='pack-data'>{embedded}</script></div></body></html>")
    return "".join(o)


def write_pack(pack: dict[str, Any], out: Path) -> dict[str, str]:
    out.mkdir(parents=True, exist_ok=True)
    (out / "pack.json").write_text(json.dumps(pack, indent=2) + "\n", encoding="utf-8")
    (out / "pack.html").write_text(render_html(pack), encoding="utf-8")
    (out / "pack.sha256").write_text(f"{pack['pack_digest']}  pack.json (canonical form, attestations excluded)\n", encoding="utf-8")
    written = {"json": str(out / "pack.json"), "html": str(out / "pack.html")}
    if shutil.which("wkhtmltopdf"):
        subprocess.run(["wkhtmltopdf", "--quiet", "--enable-local-file-access", "--page-size", "A4",
                        "--margin-top", "12mm", "--margin-bottom", "12mm", str(out / "pack.html"), str(out / "pack.pdf")],
                       capture_output=True, text=True)
        if (out / "pack.pdf").exists():
            written["pdf"] = str(out / "pack.pdf")
    return written
