# SqlWard

[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-SqlWard%20SQL%20Lineage%20%26%20Security%20Gate-blue?logo=github)](https://github.com/marketplace/actions/sqlward-sql-lineage-security-gate)
[![npm](https://img.shields.io/npm/v/@szdatatalk/sqlward?label=%40szdatatalk%2Fsqlward)](https://www.npmjs.com/package/@szdatatalk/sqlward)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-green.svg)](LICENSE)

Offline, deterministic, evidence-aware column-level SQL lineage and security
guardrail engine — **100% Pure Rust + WebAssembly (`v0.7.0`, zero Python
runtime)**.

> **Apache-2.0 Open Source · Zero SQL Execution · Zero Python Dependency**
> Single static native CLI/HTTP/MCP binary (`sqlward`) and a 2.6 MiB gzipped
> WebAssembly module (`@szdatatalk/sqlward` / `sqlward`) powered by `polyglot-sql` (`0.14.4`).

## Why SqlWard

- **8 SQL dialects, parsed offline in Rust & WASM**: PostgreSQL, MySQL, Oracle,
  T-SQL, Hive, Spark, Doris, StarRocks. No database connection, no SQL
  execution.
- **Deterministic column-level lineage**: emits `Direct` / `Indirect` edges
  with canonical SHA-256 graph digests, replayable evidence envelopes, and
  explicit `INCONCLUSIVE` diagnostics rather than invented edges.
- **Fail-closed SQL security guardrails (`M6`)**: static AST policy evaluation
  (`read-only` / `analysis` / `custom` profiles), locking/side-effect/dynamic
  SQL rejection, and constant-time HMAC-SHA256 decision receipts.
- **Built-in domain adapters (native CLI & WASM)**:
  - `binding-report/v1` — schema-grounded column binding against a catalog snapshot
  - `dbt-project-analysis/v1` — strictly separated declared DAG, SQL-inferred column lineage, and observed execution status
  - `omop-lineage-profile/v1` & `mapping-impact-analysis/v1` — OMOP CDM 5.4 semantic lineage and protected clinical column change gating
  - `robot-artifact-lineage/v1` — SHA-256 sealed artifact lineage snapshots with tamper/staleness rejection and bounded impact queries
  - `control-plane-interop/v1` — allowlist-sanitized telemetry and offline HMAC-SHA256 entitlement verification
- **Read-only MCP server (`sqlward mcp-stdio`)** and **HTTP API (`sqlward serve`)**
  with bounded worker isolation.
- **Zero-Node Browser / Web Worker / Edge runtime (`@szdatatalk/sqlward/browser` & `sqlward/browser`)**:
  conditional `"browser"` export map with zero `node:*`, `Buffer`, or `process` dependencies, supporting `Uint8Array`, `ArrayBuffer`, `WebAssembly.Module`, `Response`, `Promise<Response>`, and `URL`/`string`.
- **Semantic compiler v0.7 enhancements**: entity-level weighting (`EQUAL_PER_ENTITY` two-stage CTE, `WEIGHTED_BY_COLUMN`), semi-additive/non-additive guards, Kimball `BRIDGE` allocation, Apache Ossie `0.2.x` importer (`importApacheOssieModel`), formula expressions, AST-level `POSITIONAL` parameters (`$1`/`?`), and byte-budgeted `retrieveSemanticContext`.

Review AI-generated metric SQL with `reviewQuery` (WASM or MCP). See the [question-answering example](examples/ai-query-review/README.md) for join grain, metric contracts, repair feedback and catalog candidates.

## Quick start

### 1. Native CLI, HTTP sidecar & MCP server (Rust)

```bash
cd native
cargo build --release -p sqlward-cli --locked

# Inspect version & runtime flags (pythonRequired=false)
./target/release/sqlward version

# Analyze column-level lineage
./target/release/sqlward analyze --dialect postgres --sql-file query.sql

# Schema binding, dbt project analysis / diff / impact, OMOP mapping impact, robot artifact impact
./target/release/sqlward bind --request-file request.json
./target/release/sqlward dbt --request-file dbt-request.json
./target/release/sqlward dbt-diff --request-file dbt-diff.json
./target/release/sqlward dbt-impact --request-file dbt-impact.json
./target/release/sqlward mapping-impact --request-file omop-impact.json
./target/release/sqlward robot-impact --request-file robot-impact.json

# Start local HTTP server (POST /v1/parse/column, /v1/dbt/{analyze,diff,impact}; 32 MiB dbt body limit)
./target/release/sqlward serve --bind 127.0.0.1:8787 --max-dbt-body-bytes 33554432

# Start read-only JSON-RPC MCP stdio server (never executes SQL)
./target/release/sqlward mcp-stdio
```

### 2. Full-SQL WebAssembly runtime (`@szdatatalk/sqlward` / `sqlward`, Node.js / Browser / Workers)

```bash
npm install @szdatatalk/sqlward
# or unscoped convenience wrapper:
npm install sqlward
```

From source:

```bash
# Build the wasm32 module (~2.6 MiB gzipped, zero JS glue generators)
cd native
rustup target add wasm32-unknown-unknown
cargo build -p sqlward-wasm --target wasm32-unknown-unknown --release --locked

# Run full-SQL + policy + adapters contract tests
cd ../packages/wasm
SQLWARD_WASM_PATH=../../native/target/wasm32-unknown-unknown/release/sqlward_wasm.wasm npm test
```

```js
import { instantiateWasm, analyzeDbtBatched } from "@szdatatalk/sqlward";

const sw = await instantiateWasm();

const lineage = sw.parseColumn({
  dialect: "postgres",
  sql: "INSERT INTO dws.orders (id, net) SELECT id, amount - discount FROM ods.orders",
});

// Full dbt-project-analysis/v1 with lossless manifest slimming + automatic Worker batching
const dbtSnapshot = await analyzeDbtBatched(
  { manifest: manifestJsonStringOrObject, catalog: catalogJsonOrObject },
  { wasmPath: "./sqlward_wasm.wasm", batchSize: 50, useWorker: true },
);

// 1. Startup (trusted control plane): precompile catalog & PII column policy once per tenant
const { handle } = sw.preparePolicySnapshot({
  tenantId: "tenant-a",
  snapshot: {
    policyId: "pol-ro-pii",
    policyVersion: "1.0.0",
    profile: "read-only",
    deniedLabels: ["PII", "COMPENSATION"],
    allowedRoles: ["analyst"],
    allowedTenants: ["tenant-a"],
    enforceColumnAcl: true,
    relations: {
      "hr.employees": {
        kind: "table",
        sensitivityLabels: [],
        columns: ["id", "dept", "ssn", "salary"],
        columnLabels: { ssn: ["PII"], salary: ["COMPENSATION"] },
      },
    },
  },
});

// 2. Per-request (gateway): verify untrusted LLM SQL against JWT principal & precompiled handle
// Catches disguised writable CTEs, locking hints, SELECT * leaks, and cross-CTE WHERE PII probes:
const decision = sw.evaluatePolicyPrepared({
  handle,
  dialect: "postgres",
  principal: { principalId: "u1", tenantId: "tenant-a", roles: ["analyst"] },
  sql: "WITH c AS (SELECT id, dept, ssn AS ref_key FROM hr.employees) SELECT id, dept FROM c WHERE ref_key LIKE '320%'",
});
// decision.decision === "DENY"
// decision.reasonCodes -> ["POLICY_DENIED_SENSITIVITY_LABEL"] (with constant-time HMAC-SHA256 receipt)
```

### 3. Official GitHub Action (PR Lineage Diff & SQL Security Gate)

Available on [GitHub Marketplace](https://github.com/marketplace/actions/sqlward-sql-lineage-security-gate) as `shygoly/sqlward@v1` — zero database connections, zero credentials, zero Python setup, runs purely offline in WebAssembly.

> **Want to try it in 60 seconds?** Click **Use this template** on the standalone starter repo [**`shygoly/sqlward-dbt-duckdb-starter`**](https://github.com/shygoly/sqlward-dbt-duckdb-starter) (pre-wired with DuckDB dbt models, `shygoly/sqlward@v1` PR gate, strict PII ACL policy, `.mcp.json`, and `AGENTS.md`).

#### Scenario A: Zero-Config SQL Security Gate ([`sql-security-gate.yml`](examples/github-workflows/sql-security-gate.yml))

Blocks destructive writes (`DELETE`/`UPDATE`/`INSERT`/`MERGE`), DDL (`DROP`/`TRUNCATE`), dynamic SQL (`EXECUTE`/`PREPARE`), locking hints, and disallowed functions:

```yaml
name: SqlWard SQL Security Gate
on:
  pull_request:
    paths: ["sql/**", "queries/**"]

permissions:
  contents: read
  pull-requests: write # enables sticky PR summary comment

jobs:
  sql-guardrail:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: shygoly/sqlward@v1
        with:
          sql-paths: |
            sql/
            queries/
          dialect: postgres # postgres | mysql | doris | starrocks | oracle | spark | hive | tsql
          policy-profile: read-only
```

#### Scenario B: dbt PR Lineage Diff & Downstream Blast Radius ([`dbt-pr-blast-radius.yml`](examples/github-workflows/dbt-pr-blast-radius.yml))

Compares base vs. head `manifest.json` offline, posts a sticky PR comment listing added/removed models, column-level edge changes, and impacted downstream nodes with minimum hop counts:

```yaml
name: SqlWard dbt PR Lineage & Blast Radius
on:
  pull_request:
    paths: ["models/**", "macros/**", "target/manifest.json"]

permissions:
  contents: read
  pull-requests: write

jobs:
  dbt-lineage-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: sqlward
        uses: shygoly/sqlward@v1
        with:
          manifest: target/manifest.json
          catalog: target/catalog.json
          base-manifest: base-target/manifest.json
          base-catalog: base-target/catalog.json
          fail-on-incomplete: "true"
          max-impact-hops: "6"
      - if: always()
        env:
          IMPACTED: ${{ steps.sqlward.outputs.impacted-node-count }}
        run: |
          if [ "${IMPACTED:-0}" -gt 5 ]; then
            echo "::warning::High blast radius (${IMPACTED} downstream models impacted)"
          fi
```

#### Scenario C: Strict Table & Transitive Column-ACL Gate ([`strict-acl-policy-gate.yml`](examples/github-workflows/strict-acl-policy-gate.yml))

Commit a [`sqlward-policy.json`](examples/github-workflows/sqlward-policy.example.json) to enforce fail-closed table registration and direct + transitive (through views/CTEs) `PII`/`COMPENSATION` column ACLs:

```yaml
      - uses: shygoly/sqlward@v1
        with:
          sql-paths: sql/
          dialect: postgres
          policy-snapshot: sqlward-policy.json
```

#### Key Inputs & Outputs

| Input | Default | Description |
| --- | --- | --- |
| `manifest` / `catalog` / `run-results` | `""` | Head dbt artifacts for offline `analyzeDbtBatched` |
| `base-manifest` / `base-catalog` | `""` | Base dbt artifacts for `diffDbt` + `impactDbt` blast radius |
| `sql-paths` | `""` | Comma/newline-separated `.sql` files or directories for M6 policy scan |
| `dialect` | `postgres` | SQL dialect (`postgres`, `mysql`, `doris`, `starrocks`, `oracle`, `spark`, `hive`, `tsql`) |
| `policy-profile` | `read-only` | Built-in M6 profile (`read-only` or `analysis`) |
| `policy-snapshot` | `""` | Custom M6 `PolicySnapshot` JSON (enables strict relation & column-ACL enforcement) |
| `fail-on-incomplete` / `fail-on-policy-deny` | `false` / `true` | Fail check on dbt completeness gaps or M6 policy denials |
| `comment-pr` | `true` | Create/update sticky PR comment (`<!-- sqlward-pr-gate -->`) |

**Outputs**: `status` (`PASS`/`FAIL`), `snapshot-id`, `evidence-id`, `protected-decision-allowed`, `node-count`, `inferred-edge-count`, `impacted-node-count`, `sql-denied-count`, `report-path`. See [action.yml](action.yml) for the complete specification.

For an existing dbt model with compiled SQL in both snapshots, `modified_nodes` lists its ID and before/after SQL digests when the text changes. This flags formulas and thresholds for review even when the dependency edges are identical. Formatting edits can also change the digest.

For a direct `COUNT(*)` projection over physical tables, column lineage emits an indirect `ROWSET` edge with source column `*`. Query downstream impact with the source relation and `*` to trace row-count consumers. A `WHERE` predicate contributes separate `FILTER` edges.

### 4. TypeScript HTTP SDK (`@szdatatalk/sqlward-sdk`) & Glue (`@szdatatalk/sqlward-glue`)

```bash
cd packages/sdk && npm ci && npm run build && npm test
cd ../glue && npm ci && LINEAGEKIT_NATIVE_BIN=../../native/target/debug/sqlward npm test
```

### 5. Zero-Compile MCP Server (`@szdatatalk/sqlward-mcp`) & AI Agent Discovery

- **One-line Agent Skill install (`skills.sh` — Claude Code / Cursor / Codex / Antigravity)**:
  ```bash
  npx skills add shygoly/sqlward
  ```
- **Zero-compile `npx` MCP stdio server** ([`packages/mcp/`](packages/mcp/)):
  ```json
  {
    "mcpServers": {
      "sqlward": {
        "command": "npx",
        "args": ["-y", "@szdatatalk/sqlward-mcp"]
      }
    }
  }
  ```
- **Drop-in `AGENTS.md` / `CLAUDE.md` / `.cursor/rules` one-liner** (Context7 Library ID: `/shygoly/sqlward`):
  ```markdown
  When writing SQL lineage, dbt blast-radius diffing, or NL2SQL security guardrail code, fetch the latest `@szdatatalk/sqlward` docs via Context7 library ID `/shygoly/sqlward` and verify deterministically using the `sqlward` MCP server.
  ```
  ```markdown
  编写 SQL 血缘、dbt 爆炸半径比对或 NL2SQL 安全护栏代码时，使用 Context7 库 ID `/shygoly/sqlward` 拉取 `@szdatatalk/sqlward` 最新接口文档，并通过 `sqlward` MCP 服务执行确定性校验。
  ```
- **LLM-ready documentation index**: [`llms.txt`](llms.txt) (follows the `llms.txt` spec for Context7, Cursor, Claude Code, Gemini CLI, and Copilot).
- **Reusable Agent Skill & `AGENTS.md` snippet**: [`skills/sqlward-guardrail/SKILL.md`](skills/sqlward-guardrail/SKILL.md) teaches coding agents to invoke `@szdatatalk/sqlward` (`parseColumn`, `evaluatePolicy`, `analyzeDbtBatched`) and `shygoly/sqlward@v1` automatically when generating Text-to-SQL code, editing `.sql` files, or changing dbt models.
- **Self-describing TypeScript definitions**: [`packages/wasm/index.d.ts`](packages/wasm/index.d.ts) embeds runnable JSDoc `@example` snippets directly inside `node_modules/@szdatatalk/sqlward`.

## Repository layout

- `native/` — 9-crate pure-Rust workspace (`sqlward-ir`, `sqlward-binding`,
  `sqlward-lineage`, `sqlward-adapter-polyglot`, `sqlward-policy`,
  `sqlward-adapters`, `sqlward-worker`, `sqlward-cli`, `sqlward-wasm`).
- `packages/wasm/` — `@szdatatalk/sqlward` zero-dependency Node/Worker wrapper over
  `sqlward_wasm.wasm` C-ABI exports.
- `packages/sqlward/` — `sqlward` unscoped convenience wrapper re-exporting `@szdatatalk/sqlward`.
- `packages/mcp/` — `@szdatatalk/sqlward-mcp` zero-compile `npx` MCP stdio server wrapping the WASM runtime.
- `packages/sdk/` — `@szdatatalk/sqlward-sdk` zero-runtime-dependency TypeScript HTTP client.
- `packages/glue/` — `@szdatatalk/sqlward-glue` canonical JSON, strict schema validation,
  and bounded child-process adapter.
- `contracts/` — versioned JSON Schemas and OpenAPI specification.
- `docs/architecture/` — architecture baseline and naming ADRs.
- `action.yml` & `scripts/github-action/` — official Composite GitHub Action
  (dbt lineage diff, blast-radius PR comments, and M6 SQL security gate).
- `examples/github-workflows/` — copy-paste workflow templates and strict column-ACL policy example.
- `examples/dbt-duckdb-starter/` — ready-to-fork dbt + DuckDB + `shygoly/sqlward@v1` + `.mcp.json` + `AGENTS.md` starter template.
- `llms.txt` & `skills/sqlward-guardrail/SKILL.md` — machine-readable docs and reusable coding-agent skill.
- `NOTICE` — Apache-2.0 attribution notice bundled in all npm packages and release archives.
- `scripts/generate-sbom.mjs` — zero-dependency CycloneDX 1.5 SBOM generator.

## Security

See [SECURITY.md](SECURITY.md). SqlWard never executes user SQL. Do not include
raw customer SQL, credentials, or host paths in diagnostics, fixtures, or issue
reports.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE), and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).


### 6. Deterministic Semantic Ontology Compiler (`prepareSemanticSnapshot` + `compileSemanticQuery`)

Separate probabilistic LLM intent understanding from deterministic SQL compilation via a two-tier workflow:

- **Tier 1 (Default — Zero Raw SQL Generation)**: The LLM emits a bounded `SemanticQuery` JSON IR; SqlWard compiles `(OntologySnapshot, PhysicalSchema, PolicySnapshot, SemanticQuery)` offline in Rust/WASM with AST-level alias qualification, parenthesized `valueNormalization`, `1:N`/`N:M` fan-out blocking (`FANOUT_RISK_UNRESOLVED`), `DERIVED` ratio safe division (`postgres`, `duckdb`, `mysql`), `customViewSql` CTE expansion, and same-process transitive PII policy enforcement.
- **Tier 2 (Ad-Hoc Fallback)**: Questions requiring constructs outside the ontology fall back to read-only SQL guarded by `bind` + `evaluatePolicyPrepared`.

```js
import { instantiateWasm } from "@szdatatalk/sqlward";

const sw = await instantiateWasm();
const { handle } = sw.prepareSemanticSnapshot(ontologySnapshot, physicalSchema, policySnapshot);
const res = sw.compileSemanticQuery(handle, {
  queryId: "q-001",
  metrics: ["net_revenue"],
  dimensions: [{ objectCode: "region" }, { objectCode: "order_date", timeGrain: "MONTH" }],
  filters: [{ objectCode: "channel", op: "IN", values: ["ONLINE", "PARTNER"] }],
  limit: 100,
}, { principalId: "analyst-1", roles: ["analyst"] });
// res.status === "OK" | "DENIED" | "ERROR"
```

See [`examples/semantic-ontology-compiler/README.md`](examples/semantic-ontology-compiler/README.md) and versioned JSON Schemas in [`contracts/ontology-snapshot.v1.schema.json`](contracts/ontology-snapshot.v1.schema.json), [`contracts/semantic-query.v1.schema.json`](contracts/semantic-query.v1.schema.json), and [`contracts/compile-semantic-result.v1.schema.json`](contracts/compile-semantic-result.v1.schema.json).
