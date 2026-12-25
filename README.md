# integrity-preflight

Offline competition integrity preflight for small datathon organisers.
It runs **beside** Kaggle / Codabench / Google Forms / a spreadsheet — it
does not host anything, has no accounts, no cloud, and no dependencies
(Python ≥3.9 standard library only, Windows/macOS/Linux).

Extracted from the DataArena "Trust Desk" component after adversarial
review rejected building another generic competition platform.

## What it checks

1. **Dataset leakage / split audit** (`audit`) — exact duplicates across
   the split, ID overlap, group overlap (same school/patient/user in both
   splits), temporal leakage (train rows at/after test start), target-copy
   and deterministic target-proxy columns, near-perfect target correlation,
   suspicious post-outcome column names, distribution shift (warning only).
   Verdict is `PASS` or `HOLD` (exit code 0 / 1), so it can gate a release
   script. Every flag carries evidence; warnings never block.
2. **Sealed truth** (`seal` / `verify-seal`) — publish the SHA-256 hash of
   your hidden test labels *before* the event; reveal and verify after.
   Proves labels were not changed to favour a winner. Does not prove the
   labels are correct.
3. **Feedback budget** (`budget`) — cap how many leaderboard score reveals
   each team gets, recorded in an append-only hash-chained ledger.
   Unlimited feedback lets participants probe/oracle-extract hidden labels.
4. **Provenance ledger** (`provenance` / `verify-ledger`) — hash-chained
   event log (dataset frozen, seal published, deadline, reveal). Any
   edited entry breaks verification; appending to a broken ledger is refused.

## Install

```sh
pip install .            # from a clone of this repo
# or run without installing:
PYTHONPATH=src python -m integrity_preflight --help
```

## Demo (included examples)

```sh
integrity-preflight audit examples/clean_train.csv examples/clean_test.csv \
  --target passed --group school --time date --id id
# VERDICT: PASS ... No leakage findings.

integrity-preflight audit examples/leaky_train.csv examples/leaky_test.csv \
  --target passed --group school --time date --id id
# VERDICT: HOLD — exact duplicate, id overlap, group overlap,
# temporal leakage, target-proxy column (exit code 1)

integrity-preflight seal examples/truth.csv --id id --target passed --out seal.json
integrity-preflight verify-seal examples/truth.csv seal.json   # PASS
integrity-preflight budget ledger.jsonl --team alpha --max 5    # repeat; 6th is HOLD
integrity-preflight provenance ledger.jsonl --event "seal published"
integrity-preflight verify-ledger ledger.jsonl                 # PASS
```

## Organiser workflow

1. Before release: `audit` train/test. Fix every HOLD or document why it
   is acceptable. Keep the report.
2. Before start: `seal` the truth CSV, publish `seal.json` hash publicly,
   log it with `provenance`.
3. During: record every score reveal with `budget` under your cap.
4. After deadline: reveal truth, `verify-seal`, `verify-ledger`, publish both.

## Limitations (honest)

- Checks known leakage classes only. `PASS` does **not** prove a dataset
  is clean, fair, licensed, or well-documented.
- Near-duplicate (fuzzy) detection, semantic/target leakage through
  feature engineering, and label quality are not checked.
- Deterministic-proxy detection can flag legitimate strong features;
  treat HOLD as "explain before release", not automatic guilt.
- Hash commitments prove *unchanged*, not *correct* or *fair*.
- The ledger is tamper-evident, not tamper-proof: whoever controls the
  file can rewrite the whole chain. Publish hashes externally (repo,
  announcement post) for real evidentiary value.
- No user validation yet: willingness-to-adopt by real organisers is
  UNKNOWN. Synthetic fixtures are not customer evidence.

## Tests

```sh
PYTHONPATH=src python -m unittest discover -s tests
```

Includes clean-fixture false-hold test, leaky-fixture all-classes test,
BOM/malformed CSV handling, seal/ledger tamper tests, budget cap,
and CLI exit-code tests.

## Licence

MIT. See `LICENSE`.
