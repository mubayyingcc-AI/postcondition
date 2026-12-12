# Evaluation harness

Attacks the Paystack refund connector and the public service, compares every receipt with a
simulated provider's ground truth, and writes an evidence pack (JSON, HTML, PDF).

```bash
pip install cryptography flask
python -m evals run --out evals/out         # 38 scenarios; exits non-zero if any fail
python -m evals check evals/out/pack.json   # re-run and compare the results digest
python -m evals verify-pack evals/out/pack.json
```

## What it is, and is not

- **Self-run.** The author wrote it and ran it. It says so at the top of every pack.
- **Reproducible.** `results_digest` covers the source fingerprint and every scenario outcome, not
  timestamps or random ids, so the same source gives the same digest on any machine.
- **Able to fail.** The frozen v0.1 connector (`baseline_v01.py`) runs through the same connector
  scenarios and fails 15 of them on substantive points. `tests/test_evals.py` also checks that a connector
  that always claims success is caught by the ground-truth comparison.
- **A model, not Paystack.** `sim.py` models only behaviour seen on live test-mode runs. Passing it is
  evidence about the connector's logic under those conditions.

## Becoming independent

A reviewer runs `python -m evals run` on their own machine. If their results digest matches the pack:

```bash
python -m pcheck.cli keygen          # keep the private key; save it to a file
python -m evals attest evals/out/pack.json --key reviewer.key --name "Their Name" \
    --org "Their Org" --statement "I ran the harness myself and got the same digest." --ran-independently
```

Commit the file under `evals/attestations/` and re-run the harness. The pack verifies each signature and
lists it. **Identity is declared, not verified**: anyone can create such a file, including the author. A
reader should compare the public key with one the reviewer publishes themselves.

## Publishing a pack

`python -m evals run --out service/static/evidence` (the site serves it at `/evidence`). The fingerprint
excludes `service/static/evidence/`, `evals/out/` and `evals/attestations/`, so publishing a pack does not
change what it fingerprints. Regenerate it after pushing so it names your real commit.
