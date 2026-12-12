"""
python -m evals run [--out DIR]            run every scenario, write pack.json / pack.html / pack.pdf
python -m evals check PACK_JSON            re-run everything and compare with an existing pack
python -m evals verify-pack PACK_JSON      check the pack's own digest and its attestations
python -m evals attest PACK_JSON --key FILE --name N --org O --statement S [--ran-independently]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from evals import attest as attest_mod
from evals import pack as pack_mod


def cmd_run(args) -> int:
    pack = pack_mod.build_pack()
    out = Path(args.out)
    written = pack_mod.write_pack(pack, out)
    s = pack["summary"]
    b = s["baseline_v0_1"]
    print(f"scenarios: {s['scenarios']}  passed: {s['passed']}  failed: {s['failed']}")
    print(f"v0.1 baseline: {b['failed_substantively']} substantive failures, {b['differs_in_completeness_only']} completeness-only, {b['passed']} pass")
    print(f"review status: {pack['review']['status']}")
    print(f"source fingerprint: {pack['subject']['source_fingerprint']}")
    print(f"git: {pack['subject']['git_head']}  ({pack['subject']['git_dirty_note']})")
    print(f"results digest: {pack['results_digest']}")
    for kind, path in written.items():
        print(f"wrote {kind}: {path}")
    if "pdf" not in written:
        print("(no PDF: wkhtmltopdf not installed. Open pack.html in a browser and use Print > Save as PDF.)")
    for r in pack["scenarios"]:
        if r["current"]["result"] != "pass":
            print(f"FAILED {r['id']} {r['title']}")
            for c in r["current"]["checks"]:
                if not c["ok"]:
                    print(f"    {c['id']}: {c['detail']}")
    return 0 if s["failed"] == 0 else 1


def cmd_check(args) -> int:
    old = json.loads(Path(args.pack).read_text(encoding="utf-8"))
    new = pack_mod.build_pack()
    same_source = old["subject"]["source_fingerprint"] == new["subject"]["source_fingerprint"]
    print(f"source fingerprint: {'SAME' if same_source else 'DIFFERENT'}")
    print(f"  pack: {old['subject']['source_fingerprint']}\n  here: {new['subject']['source_fingerprint']}")
    if old["results_digest"] == new["results_digest"]:
        print("REPRODUCED: the results digest is identical.")
        return 0
    old_by = {r["id"]: r for r in old["scenarios"]}
    diffs = 0
    for r in new["scenarios"]:
        o = old_by.get(r["id"])
        if o is None or o["current"]["result"] != r["current"]["result"] or o["current"]["observed"] != r["current"]["observed"]:
            diffs += 1
            print(f"DIFFERS {r['id']}: pack={o['current']['result'] if o else 'missing'} here={r['current']['result']}")
    print(f"NOT REPRODUCED exactly ({diffs} scenario outcome(s) differ)" + ("; the source is different, so this is expected" if not same_source else ""))
    return 1


def cmd_verify_pack(args) -> int:
    pack = json.loads(Path(args.pack).read_text(encoding="utf-8"))
    ok = pack_mod.pack_digest(pack) == pack["pack_digest"]
    print(f"pack digest: {'VALID' if ok else 'DOES NOT MATCH (the pack was altered)'}")
    for a in pack["review"]["attestations"]:
        v = attest_mod.verify_attestation(a["signed"], pack["results_digest"]) if "signed" in a else a["verification"]
        print(f"attestation {a.get('file', '?')}: {'valid' if v['valid'] else 'INVALID: ' + '; '.join(v['reasons'])}")
    return 0 if ok else 1


def cmd_attest(args) -> int:
    pack = json.loads(Path(args.pack).read_text(encoding="utf-8"))
    att = attest_mod.create_attestation(
        private_key=Path(args.key).read_text().strip(), results_digest=pack["results_digest"],
        source_fingerprint=pack["subject"]["source_fingerprint"], name=args.name, organisation=args.org,
        statement=args.statement, ran_independently=args.ran_independently, environment=pack_mod.environment())
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    safe = "".join(c if c.isalnum() else "-" for c in args.name).strip("-").lower() or "reviewer"
    path = out / f"{safe}.json"
    path.write_text(json.dumps(att, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {path}\nCommit it under evals/attestations/ and re-run `python -m evals run`.")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(prog="python -m evals", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run"); r.add_argument("--out", default="evals/out"); r.set_defaults(fn=cmd_run)
    c = sub.add_parser("check"); c.add_argument("pack"); c.set_defaults(fn=cmd_check)
    v = sub.add_parser("verify-pack"); v.add_argument("pack"); v.set_defaults(fn=cmd_verify_pack)
    a = sub.add_parser("attest"); a.add_argument("pack"); a.add_argument("--key", required=True)
    a.add_argument("--name", required=True); a.add_argument("--org", required=True); a.add_argument("--statement", required=True)
    a.add_argument("--ran-independently", action="store_true"); a.add_argument("--out-dir", default="evals/attestations")
    a.set_defaults(fn=cmd_attest)
    args = p.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
