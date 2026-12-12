# Capability Delta: Semantic Ontology Compiler (`semantic-compiler`)

## ADDED Requirements

### Requirement: Version-Isolated Apache Ossie Offline Import
`SqlWard` SHALL provide a pure, offline importer that converts a supported Apache Ossie semantic model document into `SqlWard` semantic contracts without connecting to external systems or silently dropping unsupported fields.

#### Scenario: Valid Apache Ossie model imports and compiles cleanly
- **WHEN** `importApacheOssieModel` receives an Apache Ossie model containing datasets, dimensions, base/derived metrics, and composite-key relationships within the supported profile
- **THEN** it SHALL produce a deterministic `(OntologyDefinition, SemanticMappingSet)` / `OntologySnapshot` digest
- **AND** `compileSemanticQuery` SHALL compile queries against the imported model with full column lineage.

#### Scenario: Unsupported Apache Ossie modifier fails closed
- **WHEN** an Apache Ossie model declares an unsupported window, semi-additive modifier, or unmapped relationship type
- **THEN** `importApacheOssieModel` SHALL reject the model with diagnostic code `UNSUPPORTED_OSSIE_CONSTRUCT` and the offending field path rather than emitting a lossy approximation.

### Requirement: Typed Filter Validation and Optional Positional Parameterization
`SqlWard` SHALL validate `SemanticQuery.filters` literal values against available `TypedSchemaCatalog` or `SemanticObject` value types before SQL emission and SHALL support opt-in positional bind parameter emission without altering quoted identifiers.

#### Scenario: Non-numeric filter value on a numeric attribute is rejected
- **WHEN** a `SemanticQuery` filters a `NUMERIC` or `INTEGER` attribute with a non-numeric string value (such as `"abc"` or `"1 OR 1=1"`)
- **THEN** `compileSemanticQuery` SHALL return `status: "ERROR"` and diagnostic code `INCOMPATIBLE_FILTER_VALUE_TYPE` with `sql: null`.

#### Scenario: Positional parameterization preserves marker characters inside quoted identifiers
- **WHEN** `SemanticQuery.parameterMode` is `"POSITIONAL"` on a table or column whose quoted identifier contains `?` or `$1`
- **THEN** `compileSemanticQuery` SHALL emit dialect placeholders (`$1, $2` for `postgres`/`duckdb`, `?` for `mysql`) exclusively for filter values, preserve the quoted identifier verbatim, and return the ordered `params` list.

### Requirement: Multi-Grain and Role-Playing Dimension Alias Disambiguation
`SqlWard` SHALL allow projecting the same dimension object at multiple `timeGrain`s or explicit `outputAlias`es in a single query without column alias collisions across single-fact and multi-fact CTE plans.

#### Scenario: Same time dimension projected at YEAR and MONTH grains
- **WHEN** `SemanticQuery.dimensions` requests `order_date` with `timeGrain: "YEAR"` and `order_date` with `timeGrain: "MONTH"` in `STAR_JOIN` or `MULTI_FACT_CTE` mode
- **THEN** `compileSemanticQuery` SHALL emit distinct output aliases (`order_date__year` and `order_date__month`, or caller-supplied `outputAlias`es) across all CTEs and the outer `SELECT`, passing post-compile `bind` with zero duplicate or missing CTE column errors.

### Requirement: Composable Formula Derived Metrics and Dialect-Native Filtered Aggregations
`SqlWard` SHALL support bounded arithmetic `formula` expressions over child `METRIC` codes with automatic safe division and cycle detection, and SHALL lower metric `defaultFilters` to native `FILTER (WHERE ...)` clauses on dialects that support SQL:2003 filtered aggregation.

#### Scenario: Multi-metric arithmetic formula with division
- **WHEN** a `DERIVED` metric defines `formula: "(gross_revenue - discount_amount - refund_amount) / completed_orders"` across valid child metrics
- **THEN** `compileSemanticQuery` SHALL expand all child metrics, wrap the `/` denominator in dialect-safe `NULLIF(..., 0)` float division, and union the physical column lineage of all four child metrics.

#### Scenario: Metric defaultFilters use FILTER clause on PostgreSQL/DuckDB and CASE WHEN on MySQL
- **WHEN** a `BASE` metric with `defaultFilters` is compiled
- **THEN** `postgres` and `duckdb` emitters SHALL render `AGG(expr) FILTER (WHERE pred)`
- **AND** `mysql` emitter SHALL render `AGG(CASE WHEN pred THEN expr END)`.

### Requirement: Canonical Default Namespace Qualification and Complex Custom-View Lineage
`SqlWard` SHALL qualify unqualified relations using configured `defaultCatalog` / `defaultSchema` namespaces and SHALL fail closed when `customViewSql` column lineage cannot be deterministically proven against schema metadata.

#### Scenario: Custom view with `SELECT * EXCLUDE` preserves exact remaining column lineage
- **WHEN** a `LogicalTable.customViewSql` uses `SELECT * EXCLUDE (ssn) FROM patients` against a schema-bound `patients(patient_id, gender, ssn)` table where `ssn` is labeled `PII`
- **THEN** `prepareSemanticSnapshot` SHALL exclude `patients.ssn` from projected output lineage for attributes mapped to `gender`, allowing non-PII queries to pass policy evaluation while still denying queries if `ssn` is referenced in `customViewSql`'s `WHERE`/`HAVING` clause.

#### Scenario: Unbound wildcard in `customViewSql` fails closed
- **WHEN** `LogicalTable.customViewSql` contains `SELECT *` or `UNION` over a relation absent from `PhysicalSchema` / `TypedSchemaCatalog`
- **THEN** `prepareSemanticSnapshot` SHALL fail closed with `CUSTOM_VIEW_LINEAGE_INCOMPLETE` rather than guessing column lineage without a schema.
