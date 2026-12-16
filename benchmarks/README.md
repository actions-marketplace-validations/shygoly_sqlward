# SqlWard Opt-In Benchmarks

## Opt-In MIMIC-IV Demo 2.2 Metric Review Benchmark (`mimic-metric-benchmark/v1`)

This directory contains an opt-in, hash-pinned execution benchmark evaluating `reviewQuery` against the public PhysioNet **MIMIC-IV Clinical Database Demo v2.2** (`hosp` subset).

### Files
- `manifests/mimic-iv-demo-2.2.v1.json` — Pinned PhysioNet MIMIC-IV Demo v2.2 `hosp` file URLs and SHA-256 digests (`admissions.csv.gz`, `diagnoses_icd.csv.gz`, `transfers.csv.gz`), 7 reference-vs-counterexample clinical metric pairs, separate equivalent-SQL false-positive controls, and 2 oracle-only boundary demonstrations.
- `tools/run-mimic-iv-demo-benchmark.mjs` — Opt-in execution harness (`SQLWARD_RUN_MIMIC_BENCHMARK=1` or `--opt-in`) with fail-closed SHA-256 verification before SQLite (`node:sqlite`) loading, empty-CSV-to-`NULL` normalization, black-box WASM `reviewQuery` invocation (`SQLWARD_ENTRY` / `SQLWARD_WASM_PATH`), and structured JSON evidence output. Emits explicit `executionStatus: "SKIPPED"` with zero network requests when opt-in is unset.
- `tests/test-mimic-benchmark-harness.mjs` — Offline Node unit tests verifying zero-network `SKIPPED` behavior, fail-closed `DIGEST_MISMATCH` exit, and end-to-end report generation on a synthetic non-clinical micro-fixture.

### Running locally

```bash
# 1. Offline unit tests (zero network calls)
node --test benchmarks/tests/test-mimic-benchmark-harness.mjs

# 2. Opt-in MIMIC-IV Demo 2.2 live benchmark (downloads hash-pinned PhysioNet CSV.gz into gitignored cache)
SQLWARD_RUN_MIMIC_BENCHMARK=1 node benchmarks/tools/run-mimic-iv-demo-benchmark.mjs
```

### Boundaries & Caveats
- Targeted fixtures evaluate `reviewQuery` with the approved metric already selected (not natural-language intent resolution) and do **not** estimate general accuracy.
- Non-additive distinct-count decomposition (`435` vs `100`) and partial-load omission (`91` vs `100`) belong to the result/connector layer (`staticSqlDetectable: false`).
- No PhysioNet CSV/SQLite artifacts are committed to git (`benchmarks/.cache/` is gitignored).
