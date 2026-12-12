# Change: Absorb Ecosystem Semantic Compiler & MCP Guardrail Enhancements

## Why

Following `SqlWard` `v0.6.0` (`sqlward-semantic-core`, `TypedSchemaCatalog`, decoupled `OntologyDefinition` / `SemanticMappingSet`, `RelationalPlanIr`, `MultiFactCtePlanner`, and fail-closed validation), recent open-standard and competitor releases across the semantic-layer and lineage ecosystem highlight five concrete, high-leverage capabilities that belong in `SqlWard`'s offline Apache-2.0 core:

1. **Open Semantic Model Interchange (Apache Ossie / OSI)**: With Open Semantic Interchange entering the Apache Incubator (`Apache Ossie`, Apache-2.0), supporting an offline `Apache Ossie -> (OntologyDefinition, SemanticMappingSet)` importer positions `SqlWard` as an instant zero-Python Rust/WASM compiler and PII guardrail for vendor-neutral semantic models—without coupling `sqlward-semantic-core` to unfreezed draft fields.
2. **Typed Filter Validation, Parameterized Binding & Multi-Grain Alias Disambiguation (lessons from Cube Tesseract `v1.8.34–v1.8.38` & `#12470`)**: In `v0.6.0`, `render_filter_predicate` still formats arbitrary JSON values without checking `TypedSchemaCatalog` column types, emits inline literals only, and uses `dim.object_code` directly as the projection alias (which collides when the same time dimension is projected at multiple `timeGrain`s or aliased multiple times across CTEs).
3. **Composable Formula Metrics & Native `FILTER (WHERE ...)` Conditional Aggregation (lessons from OpenMetadata `2.1` & Apache Calcite `1.42.0`)**: `DERIVED` metrics currently support only two-operand `numeratorObjectCode / denominatorObjectCode` ratios, and `defaultFilters` always lower to `CASE WHEN`, whereas `postgres` and `duckdb` natively support SQL:2003 `AGG(expr) FILTER (WHERE pred)` with cleaner null/count semantics.
4. **Canonical Default Namespace & Complex-View Lineage Hardening (lessons from OpenLineage `default_database` & Recce `sqlglot` schema-less regressions)**: `compiler.rs` currently passes `default_schema: None` to post-compile binding and policy extraction. Plumb explicit `defaultCatalog` / `defaultSchema` qualification and harden `customViewSql` fail-closed lineage across `SELECT * EXCEPT/EXCLUDE/REPLACE` (`polyglot-sql@0.14.4`), `GROUP BY`/`HAVING`, literal projections, and `UNION`/`INTERSECT`.
5. **Token-Budgeted Semantic Context Slicing & Stateless MCP Protocol Hardening (lessons from OpenMetadata `2.1`/`2.0.10` & MCP `2026-07-28`)**: `@szdatatalk/sqlward-mcp` currently pins `2024-11-05` and exposes raw SQL lineage/gate tools, but does not yet expose bounded semantic context retrieval or deterministic `SemanticQuery` compilation with strict protocol-version validation and structured disambiguation responses (`input_required`-compatible).

## What Changes

- **ADDED version-isolated Apache Ossie offline importer**:
  - Translate pinned Apache Ossie (`0.2.x` profile) `Datasets`, `Fields`, `Metrics`, `Dimensions`, and composite-key `Relationships` into `(OntologyDefinition, SemanticMappingSet)` / `OntologySnapshot` v1 completely offline, failing closed (`UNSUPPORTED_OSSIE_CONSTRUCT`) on unmapped or lossy features.
- **ENHANCED `sqlward-semantic` query validation, parameterization & projection aliasing**:
  - Validate `FilterRequest.values` against `TypedSchemaCatalog` / semantic attribute types (`INCOMPATIBLE_FILTER_VALUE_TYPE`).
  - Add opt-in `parameterMode` (`"INLINE"` default | `"POSITIONAL"`) returning dialect bind placeholders (`$1, $2` on `postgres`/`duckdb`, `?` on `mysql`) and an ordered `params` list while leaving marker characters inside quoted identifiers untouched.
  - Support optional `DimensionRequest.outputAlias` and deterministic `<objectCode>__<timeGrain>` disambiguation across `StarJoinPlanner` and `MultiFactCtePlanner` (`sw_fact_i` / `sw_spine`).
- **ENHANCED composable `DERIVED` metrics & conditional aggregation lowering**:
  - Support bounded arithmetic `formula` expressions over child metric codes (e.g., `gross_revenue - refund_amount`, `(online_orders + partner_orders) / visits`) with DAG cycle detection, automatic safe-division lowering on `/`, and cross-fact cluster propagation.
  - Emit native `AGG(expr) FILTER (WHERE pred)` on `postgres` and `duckdb` for metric `defaultFilters`, retaining `CASE WHEN pred THEN expr END` on `mysql`.
- **ENHANCED canonical namespace qualification & complex `customViewSql` fail-closed lineage**:
  - Add optional `defaultCatalog` and `defaultSchema` to catalog/snapshot configuration and plumb them into `build_binding_report` and `extract_policy_facts_with_catalog`.
  - Guarantee schema-bound column lineage (or deterministic `INCONCLUSIVE` / `CUSTOM_VIEW_LINEAGE_INCOMPLETE` blocking—never schema-less guessing) on `customViewSql` using `SELECT * EXCEPT/EXCLUDE/REPLACE`, `UNION`/`INTERSECT`, `GROUP BY`/`HAVING`, and literal columns.
- **ADDED semantic MCP tools & protocol version hardening in `@szdatatalk/sqlward-mcp`**:
  - Add `sqlward_semantic_context` (token-budgeted ontology slice for LLM structured output) and `sqlward_compile_semantic_query` (offline WASM semantic compilation + policy gate).
  - Support explicit protocol-version negotiation (`2024-11-05` through `2026-07-28` stateless `_meta` requests), reject unsupported `MCP-Protocol-Version` values fail-closed, and attach structured `inputRequired` repair metadata on ambiguous or disallowed semantic queries.

## Dependencies

Priority: P1 (`v0.7+`). Prerequisites (completed in `v0.6.0`): `extract-shared-semantic-core`, `decouple-ontology-and-schema-mapping`, `add-typed-schema-catalog`, `add-relational-plan-ir`, `harden-semantic-compiler-validation`.

## Impact

- **Affected specs**:
  - `specs/semantic-compiler/spec.md` (capability delta)
  - `specs/mcp-semantic-tools/spec.md` (new capability delta)
- **Affected code**:
  - `contracts/` (`semantic-query.v1.schema.json`, `compile-semantic-result.v1.schema.json`, `apache-ossie-import.v1.schema.json`)
  - `native/crates/sqlward-semantic-core/` (Apache Ossie adapter, formula AST validator, default namespace identity)
  - `native/crates/sqlward-semantic/` (`compiler.rs`, `emitter.rs`, `multi_fact.rs`, `expr.rs`)
  - `native/crates/sqlward-wasm/` & `packages/wasm/` (`importApacheOssieModel`, `retrieveSemanticContext`, `params` output)
  - `packages/mcp/` (`server.mjs`, `server.json`, MCP tests)
- **Open-Core & Compatibility Boundaries**:
  - Existing v1 inputs (`parameterMode` omitted -> `"INLINE"`, two-field `numeratorObjectCode`/`denominatorObjectCode` ratios, single-grain dimensions) remain 100% backwards-compatible.
  - Multi-warehouse federation (`COHORT_UNION`, `ENTITY_FEDERATED_JOIN`), enterprise/Xinchuang dialects (`starrocks`, `oracle`, `dameng`, `kingbase`), persistent registries, write ETL workflows, and RBAC/approval control planes remain strictly in `DataGovernance`.
