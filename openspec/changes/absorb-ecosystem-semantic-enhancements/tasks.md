# Tasks: Absorb Ecosystem Semantic Compiler & MCP Guardrail Enhancements

## 1. Contracts & Interop Schemas

- [ ] 1.1 Extend `contracts/semantic-query.v1.schema.json` and `contracts/compile-semantic-result.v1.schema.json` with optional `parameterMode` (`"INLINE"` | `"POSITIONAL"`), `DimensionRequest.outputAlias`, `CompileSemanticResult.params`, and `inputRequired` repair hints.
- [ ] 1.2 Extend `contracts/ontology-definition.v1.schema.json` and `contracts/ontology-snapshot.v1.schema.json` with optional `MetricSpec.formula`, `SemanticObject.valueType`, `defaultCatalog`, and `defaultSchema`.
- [ ] 1.3 Add `contracts/apache-ossie-import.v1.schema.json` documenting the supported Apache Ossie (`0.2.x` profile) input contract and diagnostic output.

## 2. Rust Semantic Core & Compiler Enhancements (`sqlward-semantic-core` & `sqlward-semantic`)

- [ ] 2.1 Implement the version-isolated offline Apache Ossie importer (`import_apache_ossie`) lowering supported datasets, fields, metrics, dimensions, and composite-key relationships into `(OntologyDefinition, SemanticMappingSet)` / `OntologySnapshot`, failing closed (`UNSUPPORTED_OSSIE_CONSTRUCT`) on unsupported constructs.
- [ ] 2.2 Implement compile-time typed filter validation against `TypedSchemaCatalog` / `valueType` (`INCOMPATIBLE_FILTER_VALUE_TYPE`) and AST-level `POSITIONAL` parameter allocation (`$1..$n` for `postgres`/`duckdb`, `?` for `mysql`) without corrupting marker characters inside quoted identifiers.
- [ ] 2.3 Implement `DimensionRequest.outputAlias` and automatic `<objectCode>__<timeGrain>` multi-grain alias disambiguation across both `StarJoinPlanner` and `MultiFactCtePlanner` (`sw_fact_i` and `sw_spine`).
- [ ] 2.4 Implement bounded arithmetic `formula` parsing and lowering for composable `DERIVED` metrics (DAG cycle checks, recursive safe-division lowering on `/`, and multi-fact cluster resolution).
- [ ] 2.5 Add `DialectEmitter::render_filtered_aggregate` emitting SQL:2003 `AGG(expr) FILTER (WHERE pred)` on `postgres` and `duckdb` and `CASE WHEN pred THEN expr END` on `mysql`.
- [ ] 2.6 Plumb `defaultCatalog` / `defaultSchema` through `prepare_semantic_snapshot`, `build_binding_report`, and `extract_policy_facts_with_catalog`, and harden fail-closed `customViewSql` column lineage for `SELECT * EXCEPT/EXCLUDE/REPLACE`, `UNION`/`INTERSECT`, `GROUP BY`/`HAVING`, and literal projections.
- [ ] 2.7 Implement `retrieve_semantic_context` in Rust/WASM for deterministic, byte-budgeted ontology context slicing.

## 3. WASM & MCP Integration (`sqlward-wasm`, `packages/wasm`, `packages/mcp`)

- [ ] 3.1 Export `importApacheOssieModel` and `retrieveSemanticContext` in `sqlward-wasm` and `packages/wasm` (`index.js`, `index.d.ts`) with 1 MiB input bounds and native/WASM parity tests.
- [ ] 3.2 Add `sqlward_semantic_context` and `sqlward_compile_semantic_query` tools to `packages/mcp/src/server.mjs`, enforce strict protocol-version negotiation (`2024-11-05` through `2026-07-28`, rejecting unknown versions fail-closed), and emit structured `inputRequired` candidates on recoverable query diagnostics.

## 4. Verification & Documentation

- [ ] 4.1 Add positive and fail-closed negative fixtures covering every scenario in `specs/semantic-compiler/spec.md` and `specs/mcp-semantic-tools/spec.md` while keeping all existing `v0.6.0` golden tests intact.
- [ ] 4.2 Run `cargo fmt --check`, `cargo clippy --workspace -- -D warnings`, `cargo test --workspace`, WASM parity tests, and `@szdatatalk/sqlward-mcp` protocol/tool tests.
- [ ] 4.3 Update `README.md`, `llms.txt`, and `packages/mcp/server.json` only after all tests pass and independent review confirms Open-Core boundaries.
