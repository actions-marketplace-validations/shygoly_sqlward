# Design: Absorb Ecosystem Semantic Compiler & MCP Guardrail Enhancements

## Context

`SqlWard` `v0.6.0` established the decoupled semantic foundation (`sqlward-semantic-core`, `TypedSchemaCatalog`, `RelationalPlanIr`, `MultiFactCtePlanner`, and `polyglot-sql@0.14.4`). Surveying recent production issues and architectural shifts across the semantic/lineage ecosystem reveals five high-ROI enhancements that eliminate real-world compiler edge cases while keeping `SqlWard` strictly offline, stateless, and database-free.

## Ecosystem Signals -> Architectural Decisions

| Ecosystem Signal | Failure Mode / Opportunity Observed | SqlWard Design Response |
| :--- | :--- | :--- |
| **Apache Ossie (incubating)** (`0.2.x` JSON/YAML spec) | Vendor semantic views (Snowflake/Databricks) are single-warehouse silos; dbt Platform meters semantic queries (5k–20k/mo). | Provide a **version-isolated offline importer** (`import_apache_ossie`) into `(OntologyDefinition, SemanticMappingSet)` without tying internal IR structs to draft Ossie fields. |
| **Cube Tesseract** (`#13041`, `#12914`, `#13303`, `#12941`, `#12470`) | Untyped filter literals on numeric fields; param marker corruption inside identifiers; column alias collisions when projecting one dimension at multiple time grains or views across CTEs. | Validate filter literals against `TypedSchemaCatalog`; add opt-in `POSITIONAL` bind params (`$1`/`?`) via AST literal lowering; auto-disambiguate `<objectCode>__<timeGrain>` & `outputAlias` across `sw_fact_i` and `sw_spine`. |
| **OpenMetadata 2.1 & Apache Calcite 1.42.0** | Real business metrics form multi-level arithmetic DAGs (`net = gross - discounts - refunds`), not just `A / B`; `CASE WHEN` conditional agg alters `COUNT` semantics vs SQL:2003 `FILTER`. | Add bounded arithmetic `formula` AST for `DERIVED` metrics (with automatic `NULLIF` safe division on `/`); lower `defaultFilters` to `AGG(expr) FILTER (WHERE pred)` on `postgres`/`duckdb` and `CASE WHEN` on `mysql`. |
| **OpenLineage (`default_database`) & Recce (`sqlglot` breakage)** | Schema-less column guessing broke on `GROUP BY`/`HAVING`, subqueries, literals, and `UNION`; unqualified tables lack canonical 3-part lineage origins. | Plumb `defaultCatalog`/`defaultSchema` through snapshot prep, binder, and policy extractor; enforce schema-bound lineage on `SELECT * EXCEPT/EXCLUDE/REPLACE` and `UNION` views, failing closed (`CUSTOM_VIEW_LINEAGE_INCOMPLETE`) when unproven. |
| **OpenMetadata 2.1/2.0.10 & MCP `2026-07-28`** | Dumping full ontologies overflows LLM context; accepting unknown `MCP-Protocol-Version` causes silent protocol drift; stateless HTTP favors MRTR `input_required` disambiguation. | Add deterministic `retrieve_semantic_context` (keyword/graph-pruned under a byte/token budget) + `sqlward_compile_semantic_query` MCP tools; enforce strict `MCP-Protocol-Version` checks and emit `inputRequired` repair hints. |

## Detailed Technical Design

### 1. Isolated Apache Ossie Adapter (`sqlward-semantic-core::interop::ossie`)
- Accepts an Apache Ossie JSON document (or pre-parsed YAML->JSON value from JS/CLI so the WASM core avoids heavy YAML dependencies if unneeded, or uses a minimal bounded parser).
- Maps Ossie `datasets` -> `LogicalTable` / catalog refs, `fields` & `dimensions` -> `ATTRIBUTE` / `DIMENSION` objects + `SemanticMapping`, `metrics` -> `BASE` / `DERIVED` `METRIC` objects, and composite-key `relationships` -> `SemanticLink`.
- **Fail-Closed Rule**: Any Ossie expression, window/semi-additive modifier, or relationship type without a lossless `SqlWard` semantic representation returns `UNSUPPORTED_OSSIE_CONSTRUCT` with exact JSON pointer path—never silently ignored.

### 2. Typed Filter Validation, Parameterized Lowering & Multi-Grain Projection Aliases
- **Typed Filter Check**: When `TypedSchemaCatalog` (or explicit `SemanticObject.valueType`) declares a column/attribute as `NUMERIC`, `INTEGER`, `BOOLEAN`, `DATE`, or `TIMESTAMP`, `validate_semantic_query` validates every `FilterRequest.values` element before planning:
  - Numeric/Integer rejects non-numeric strings (e.g., `"abc"`, `"1 OR 1=1"`) with `INCOMPATIBLE_FILTER_VALUE_TYPE`.
  - Date/Timestamp validates ISO-8601 lexical format and emits typed literals (`CAST('2026-01-01' AS DATE)` or parameterized bind values).
- **Opt-In Parameterized Compilation (`parameterMode`)**:
  - `"INLINE"` (default): existing escaped SQL literal output (`CompileSemanticResult.params` omitted or empty).
  - `"POSITIONAL"`: filter values are allocated only at AST literal value nodes (never via regex replacement on rendered SQL strings, preventing Cube `#13303` identifier marker corruption), emitting `$1, $2, ...` for `postgres`/`duckdb` and `?` for `mysql`, returning typed `params: Vec<SqlParam>` in `CompileSemanticResult`.
  - Post-compile `bind` and `extract_policy_facts_with_catalog` continue to run cleanly on parameterized SQL.
- **Multi-Grain & Role-Playing Dimension Aliases**:
  - `DimensionRequest` gains optional `outputAlias: Option<String>`.
  - Effective output alias rule:
    1. Explicit `outputAlias` if provided (validated as safe identifier and unique across all `select_items`, else `DUPLICATE_OUTPUT_ALIAS`).
    2. If the same `objectCode` appears more than once in `query.dimensions` with different `timeGrain`s and no `outputAlias`, auto-assign `<objectCode>__<grain_lower>` (e.g., `order_date__year`, `order_date__month`); single occurrence preserves `<objectCode>` for 100% backwards compatibility.
  - `MultiFactCtePlanner` keys `sw_fact_i` and `sw_spine` dimension columns by effective projection key (`(objectCode, timeGrain, outputAlias)`), preventing CTE column collisions (`#12470`).

### 3. Composable `FORMULA` Derived Metrics & Dialect-Native `FILTER (WHERE ...)`
- **Bounded Metric Formula Parser**:
  - `MetricSpec` gains optional `formula: Option<String>` (mutually compatible with legacy `numeratorObjectCode` / `denominatorObjectCode`, which internally desugars to `numerator / denominator`).
  - Allowed grammar is a tiny, deterministic arithmetic expression parser (identifiers = `METRIC` `objectCode`s, numeric constants, `+`, `-`, `*`, `/`, parentheses; max depth 16; no arbitrary SQL tokens or function calls).
  - Every `/` node lowers through `emitter.render_safe_divide(lhs, rhs)` so division-by-zero protection is guaranteed at every nesting level.
  - `collect_object_requirements` traverses all referenced child metric codes with `CYCLIC_DERIVED_METRIC` detection and transitive `object_lineage` unioning across single-fact and multi-fact plans.
- **Conditional Aggregation Lowering**:
  - Add `DialectEmitter::render_filtered_aggregate(&self, agg: AggregationKind, expr_sql: &str, filter_pred_sql: Option<&str>) -> String`.
  - `PostgresEmitter` & `DuckDbEmitter`: when `filter_pred_sql` is `Some(p)`, emit `AGG(expr) FILTER (WHERE p)` (and `COUNT(DISTINCT expr) FILTER (WHERE p)`).
  - `MySqlEmitter`: emit `AGG(CASE WHEN p THEN expr END)` (and `COUNT(DISTINCT CASE WHEN p THEN expr END)`).

### 4. Canonical `defaultCatalog` / `defaultSchema` & Complex `customViewSql` Guardrails
- Add optional `default_catalog: Option<String>` and `default_schema: Option<String>` to `OntologySnapshot` / `TypedSchemaCatalog`.
- Normalize unqualified `physicalRelation` names and `customViewSql` base table references using `(default_catalog, default_schema)` during `prepare_semantic_snapshot`, and pass `default_schema` to `BindingReportRequest` and `extract_policy_facts_with_catalog`.
- Enforce strict schema-bound column resolution on `customViewSql` containing:
  - `SELECT * EXCEPT (...)` / `SELECT * EXCLUDE (...)` / `SELECT * REPLACE (...)` (via `polyglot-sql@0.14.4`),
  - `UNION` / `UNION ALL` / `INTERSECT` branch column alignment,
  - `GROUP BY` / `HAVING` and literal-projected columns (recording zero false physical-column dependencies for pure literals while still tracking `WHERE`/`HAVING` filter columns in transitive PII lineage!).
- If any branch or wildcard expansion in `customViewSql` cannot be deterministically bound against `PhysicalSchema` / `TypedSchemaCatalog`, `prepare_semantic_snapshot` fails closed with `CUSTOM_VIEW_LINEAGE_INCOMPLETE`.

### 5. Semantic Context Slicing & Stateless MCP Hardening (`@szdatatalk/sqlward-mcp`)
- **`retrieve_semantic_context(snapshot, request)`**:
  - Pure Rust/WASM function accepting `{ queryHint?: string, focusObjects?: string[], maxBytes?: number }`.
  - Scores objects by deterministic lexical token match + 1-hop reachable dimensions/metrics in `join_graph`, returning a compact JSON summary (`metrics`, `compatibleDimensions`, `filterableAttributes`, `timeGrains`, `sensitivityTier`) guaranteed to stay within `maxBytes` (default `16_384` bytes) and omitting raw physical SQL expressions so LLMs are not tempted to write raw SQL.
- **MCP Protocol & Tool Additions (`packages/mcp/src/server.mjs`)**:
  - Accept negotiated protocol versions `["2024-11-05", "2025-03-26", "2026-07-28"]` (including stateless per-request `_meta.protocolVersion` discovery while maintaining stdio backwards compatibility), and reject unknown protocol versions fail-closed with JSON-RPC invalid-params / HTTP 400 semantics.
  - Add read-only MCP tools `sqlward_semantic_context` and `sqlward_compile_semantic_query`.
  - When `sqlward_compile_semantic_query` encounters `DISALLOWED_DIMENSION`, `AMBIGUOUS_MULTI_FACT_FILTER`, or `UNKNOWN_SEMANTIC_OBJECT` with close suggestions, include a structured `inputRequired` block (`missingOrInvalidField`, `allowedCandidates`) alongside `diagnostics` so MCP `2026-07-28` MRTR-capable hosts or agent loops can prompt or self-repair deterministically.

## Verification and Rollout

- **Backwards Compatibility**: All existing `v0.6.0` Rust, WASM, CLI, and MCP golden tests MUST pass unmodified.
- **Negative & Adversarial Tests**:
  - SQL injection string (`"100) OR 1=1 --"`) passed as numeric filter value -> rejected with `INCOMPATIBLE_FILTER_VALUE_TYPE` in both `INLINE` and `POSITIONAL` modes.
  - Quoted column name containing `$1` or `?` in `POSITIONAL` mode -> identifier preserved verbatim, parameter indices uncorrupted.
  - `customViewSql` with `SELECT * EXCLUDE (ssn)` vs `SELECT *` on a table with `PII`-labeled `ssn` -> `EXCLUDE (ssn)` omits `ssn` from projected output lineage (unless referenced in `WHERE`), whereas `SELECT *` triggers `POLICY_DENIED_COLUMN_LABEL`.
  - Cyclic 3-node `formula` (`a -> b -> c -> a`) -> rejected with `CYCLIC_DERIVED_METRIC`.
  - Unsupported `MCP-Protocol-Version` -> deterministically rejected.
