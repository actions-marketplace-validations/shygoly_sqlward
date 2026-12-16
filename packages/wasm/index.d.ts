/**
 * `@szdatatalk/sqlward` — Offline, zero-Python Pure-Rust WebAssembly runtime for
 * column-level SQL lineage (8 dialects), fail-closed M6 SQL security guardrails,
 * transitive column ACLs, cryptographic decision receipts, and dbt/OMOP/Robot adapters.
 *
 * Never executes SQL and never requires a database connection.
 *
 * @example
 * ```ts
 * import { instantiateWasm } from "@szdatatalk/sqlward";
 *
 * const sw = await instantiateWasm();
 * const lineage = sw.parseColumn({
 *   dialect: "postgres",
 *   sql: "INSERT INTO dws.orders (id, net) SELECT id, amount - discount FROM ods.orders",
 * });
 * ```
 * @packageDocumentation
 */

export const PROMOTED: true;
export const CONTRACT_VERSION: "0.7.0";
export const MAX_WASM_INPUT_BYTES: 1048576;
export const MAX_WASM_DBT_INPUT_BYTES: 8388608;

/** Supported SQL dialects parsed offline in Rust + WebAssembly. */
export type SqlDialect =
  | "postgres"
  | "mysql"
  | "doris"
  | "starrocks"
  | "oracle"
  | "spark"
  | "hive"
  | "tsql";

export interface LineageEdge {
  sourceTable: string;
  sourceColumn: string;
  targetTable: string;
  targetColumn: string;
  dependencyType: "DIRECT" | "INDIRECT" | "Direct" | "Indirect" | string;
  relation: string;
  transformExpr?: string | null;
  maskingApplied?: boolean;
}

export interface ParseColumnRequest {
  dialect: SqlDialect | string;
  sql: string;
  catalogSchema?: Record<string, string[]>;
  defaultSchema?: string;
  preserveAsWritten?: boolean;
  [key: string]: unknown;
}

export interface ParseColumnStatement {
  statementIndex?: number;
  status?: string;
  edges: LineageEdge[];
  notes?: string[];
  [key: string]: unknown;
}

export interface ParseColumnResult {
  status: "OK" | "INCONCLUSIVE" | "ERROR" | string;
  statements: ParseColumnStatement[];
  notes?: string[];
  [key: string]: unknown;
}

export interface PolicyRelationMetadata {
  kind: "table" | "view" | string;
  sensitivityLabels?: string[];
  columns?: string[];
  columnLabels?: Record<string, string[]>;
  viewSql?: string;
  [key: string]: unknown;
}

export interface PolicySnapshot {
  policyId: string;
  policyVersion: string;
  profile: "read-only" | "analysis" | "custom" | string;
  relations: Record<string, PolicyRelationMetadata>;
  deniedLabels?: string[];
  enforceColumnAcl?: boolean;
  allowMultipleStatements?: boolean;
  allowWriteStatements?: boolean;
  allowUnknownFunctions?: boolean;
  allowUnknownRelations?: boolean;
  allowedFunctions?: string[];
  allowedRoles?: string[];
  allowedTenants?: string[];
  columnGrants?: Array<{
    principalOrRole: string;
    relation: string;
    column: string;
    effect: "ALLOW" | "DENY";
  }>;
  [key: string]: unknown;
}

export interface TrustedPrincipal {
  principalId: string;
  tenantId: string;
  roles: string[];
}

export interface PolicyEvaluationRequest {
  dialect: SqlDialect | string;
  sql: string;
  snapshot: PolicySnapshot;
  principal: TrustedPrincipal;
  caseSettingProvided?: boolean;
  [key: string]: unknown;
}

export interface PreparePolicySnapshotRequest {
  tenantId: string;
  snapshot: PolicySnapshot;
  [key: string]: unknown;
}

export interface PreparedPolicySnapshotResult {
  handle: string;
  tenantId?: string;
  relationCount?: number;
  [key: string]: unknown;
}

export interface PreparedPolicyEvaluationRequest {
  handle: string;
  dialect: SqlDialect | string;
  sql: string;
  principal: TrustedPrincipal;
  caseSettingProvided?: boolean;
  [key: string]: unknown;
}

export interface PolicyDecisionReport {
  contractVersion: string;
  decision: "ALLOW" | "DENY" | string;
  parseStatus: string;
  sqlHash: string;
  statementCount: number;
  reasonCodes: string[];
  reasonDetails: string[];
  diagnostics: unknown[];
  [key: string]: unknown;
}

export interface DbtAnalysisRequest {
  /** Raw dbt `manifest.json` string or parsed JSON object. */
  manifest: Record<string, unknown> | string;
  /** Optional raw dbt `catalog.json` string or parsed JSON object. */
  catalog?: Record<string, unknown> | string | null;
  /** Optional raw dbt `run_results.json` string or parsed JSON object. */
  run_results?: Record<string, unknown> | string | null;
  /** Run SQL column-level lineage extraction on compiled model SQL (default `true`). */
  analyze_sql?: boolean;
  analyzeSql?: boolean;
  [key: string]: unknown;
}

export interface DbtProjectSnapshot {
  contract_version: string;
  operation: string;
  status: string;
  snapshot_id: string;
  evidence_id: string;
  dialect: string;
  protected_decision_allowed: boolean;
  nodes: Array<Record<string, unknown>>;
  edges: {
    declared: Array<Record<string, unknown>>;
    inferred: Array<Record<string, unknown>>;
  };
  completeness: {
    capability_gaps?: string[];
    [key: string]: unknown;
  };
  diagnostics: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface DbtDiffRequest {
  base: DbtProjectSnapshot | Record<string, unknown>;
  head: DbtProjectSnapshot | Record<string, unknown>;
}

export interface QueryKey { table: string; column: string }
export interface QueryRelationship {
  left: QueryKey; right: QueryKey;
  cardinality: "one-to-one" | "one-to-many" | "many-to-one" | "many-to-many";
}
export interface QueryCatalog {
  version: string;
  relations: Record<string, { columns: string[]; primaryKey?: string[]; partitionKeys?: string[] }>;
  metrics?: Array<{ id: string; baseTable: string; grain: string; dialect: string; sql: string; dialectSql?: Record<string, string> }>;
  relationships?: QueryRelationship[];
}
export interface QueryReviewRequest {
  catalog: QueryCatalog; sql?: string; dialect?: string; metricId?: string; relatedTables?: string[];
  previousSql?: string; targetDialect?: string;
}
export interface QueryReviewContext {
  catalogVersion: string; metricId: string | null; grain: string | null; baseTable: string | null;
  entityKey: string[]; approvedSql: string | null; candidateMetrics: Array<{id: string; grain: string}>;
  paths: Array<{to: string; steps: Array<{from: string; to: string; link: QueryRelationship}> | null}>;
}
export interface QueryColumn { column: string; qualifier: string | null; span: [number, number] | null }
export interface QueryDiagnostic { code: string; location: string; hint: string; severity: "review" | "advisory"; span?: [number, number] }
export type QueryReviewResult = QueryReviewContext & ({status: "CONTEXT"} | {
  status: "MATCH" | "REVIEW"; diagnostics: QueryDiagnostic[];
  bindings: Array<QueryColumn & {source: QueryKey | null}>;
  groupBy: string[]; projections: string[]; predicate: string | null;
  targetSql: string | null; translationStatus: "TARGET_PARSED" | "APPROVED_TARGET" | "TARGET_REVIEW_REQUIRED" | null;
  repair?: {before: string; after: string; clearedCodes: string[]};
});
export interface QueryCandidateRequest { sql: string; dialect?: string; sourceId: string; revision: string }
export interface QueryCandidate {
  status: "CANDIDATE"; sourceId: string; revision: string; sql: string; dialect: string;
  relations: Array<{name: string; qualifier: string}>; joinKeys: Array<QueryColumn[] | null>;
  projections: string[]; predicate: string | null; groupBy: string[];
}

export interface DbtSnapshotDiff {
  modified_nodes: Array<{ unique_id: string; before_sha256: string; after_sha256: string }>;
  contract_version: string;
  operation: string;
  base_snapshot_id: string;
  head_snapshot_id: string;
  added_nodes: string[];
  removed_nodes: string[];
  added_declared_edges: Array<Record<string, unknown>>;
  removed_declared_edges: Array<Record<string, unknown>>;
  added_inferred_edges: Array<Record<string, unknown>>;
  removed_inferred_edges: Array<Record<string, unknown>>;
}

export interface DbtImpactRequest {
  snapshot: DbtProjectSnapshot | Record<string, unknown>;
  origin_node: string;
  direction?: "downstream" | "upstream" | "both";
  max_hops?: number;
}

export interface DbtImpactResult {
  contract_version: string;
  operation: string;
  origin_node: string;
  direction: string;
  impacted_nodes: string[];
  depth_by_node: Record<string, number>;
  impacted_inferred_columns: string[];
}

export interface EdgeComparisonReport {
  matchCount: number;
  missingInActual: string[];
  unexpectedInActual: string[];
  isMatch: boolean;
}

export interface WasmVersionInfo {
  version: string;
  promoted: boolean;
  sqlParseInWasm: boolean;
  pythonRequired?: boolean;
  dialects?: string[];
  [key: string]: unknown;
}


export type SemanticTableRole = "FACT" | "LOOKUP" | "DIMENSION" | "BRIDGE";
export type SemanticObjectType = "METRIC" | "DIMENSION" | "ATTRIBUTE";
export type SemanticMetricKind = "BASE" | "DERIVED";
export type SemanticAggregationKind = "SUM" | "COUNT" | "COUNT_DISTINCT" | "AVG" | "MIN" | "MAX";
export type SemanticMappingRole = "MEASURE" | "KEY" | "DESC" | "TIME" | "FILTER";
export type SemanticCardinality = "1:1" | "N:1" | "1:N" | "N:M";
export type SemanticJoinType = "LEFT" | "INNER";
export type SemanticPlannerMode = "STAR_JOIN" | "MULTI_FACT_CTE";
export type SemanticCompileMode = "QUERY_LEGACY" | "STRICT_READ_ONLY" | "STRICT_EXECUTABLE_WRITE";
export type SemanticPolicyEvaluationStatus =
  | "EVALUATED_ALLOW"
  | "EVALUATED_DENY"
  | "NOT_EVALUATED_LEGACY_READ_ONLY"
  | "MISSING_POLICY"
  | "STALE_POLICY_DIGEST";
export type SemanticTimeGrain = "DAY" | "WEEK" | "MONTH" | "QUARTER" | "YEAR";
export type SemanticFilterOp =
  | "EQ"
  | "NEQ"
  | "GT"
  | "GTE"
  | "LT"
  | "LTE"
  | "IN"
  | "NOT_IN"
  | "LIKE"
  | "IS_NULL"
  | "IS_NOT_NULL";

export type PhysicalSchema = Record<string, string[]>;

export type SemanticAdditivity = "ADDITIVE" | "SEMI_ADDITIVE" | "NON_ADDITIVE";
export type SemanticWeightingMode = "RECORD" | "EQUAL_PER_ENTITY" | "WEIGHTED_BY_COLUMN";

export interface SemanticWeightingSpec {
  mode: SemanticWeightingMode;
  unitKeyObjectCode?: string | null;
  outerAggregation?: SemanticAggregationKind | null;
  minRecordsPerUnit?: number | null;
  weightColumn?: string | null;
  weightObjectCode?: string | null;
  requirePositiveWeight?: boolean;
}

export interface LogicalTable {
  logicalTableId: string;
  tableRole: SemanticTableRole;
  physicalRelation?: string | null;
  customViewSql?: string | null;
  logicalSize?: number | null;
}

export interface SemanticFilter {
  objectCode: string;
  op: SemanticFilterOp;
  values?: Array<string | number | boolean | null>;
}

export interface SemanticObjectSpec {
  metricKind?: SemanticMetricKind | null;
  aggregation?: SemanticAggregationKind | null;
  numeratorObjectCode?: string | null;
  denominatorObjectCode?: string | null;
  formula?: string | null;
  defaultFilters?: SemanticFilter[];
  allowedDimensions?: string[];
  additivity?: SemanticAdditivity | null;
  nonAdditiveDimensions?: string[];
  weighting?: SemanticWeightingSpec | null;
  [key: string]: unknown;
}

export interface SemanticObject {
  objectCode: string;
  objectType: SemanticObjectType;
  maxSensitivity?: string | null;
  valueType?: string | null;
  spec?: SemanticObjectSpec;
}

export interface SemanticMapping {
  objectCode: string;
  mappingRole: SemanticMappingRole;
  logicalTableId: string;
  physicalColumn?: string | null;
  expressionSql?: string | null;
  valueNormalization?: Record<string, string> | null;
  priority?: number;
}

export interface SemanticJoinSpec {
  leftColumn: string;
  rightColumn: string;
  joinType?: SemanticJoinType;
}

export interface SemanticLink {
  fromLogicalTableId: string;
  toLogicalTableId: string;
  linkType?: string;
  cardinality: SemanticCardinality;
  joinSpecs: SemanticJoinSpec[];
  allocationWeightColumn?: string | null;
  joinCost?: number | null;
}

export interface OntologySnapshot {
  schemaVersion: "1.0.0";
  snapshotId: string;
  dialect: "postgres" | "duckdb" | "mysql" | string;
  defaultCatalog?: string | null;
  defaultSchema?: string | null;
  logicalTables: LogicalTable[];
  objects: SemanticObject[];
  mappings: SemanticMapping[];
  links: SemanticLink[];
  allowedFunctions?: string[];
  extensions?: Record<string, unknown>;
}

export interface SemanticDimensionRequest {
  objectCode: string;
  timeGrain?: SemanticTimeGrain | null;
  outputAlias?: string | null;
}

export type SemanticParameterMode = "INLINE" | "POSITIONAL";

export interface SqlParam {
  index: number;
  placeholder: string;
  value: unknown;
  valueType?: string | null;
}

export interface InputRequiredHint {
  field: string;
  reasonCode: string;
  message: string;
  allowedCandidates: string[];
}

export interface SemanticContextRequest {
  handle?: string;
  ontologySnapshot?: OntologySnapshot;
  physicalSchema?: PhysicalSchema;
  queryHint?: string | null;
  focusObjects?: string[];
  maxBytes?: number | null;
  includeExpressions?: boolean;
}

export interface SemanticContextSlice {
  snapshotId: string;
  dialect: string;
  maxBytes: number;
  usedBytes: number;
  truncated: boolean;
  metrics: Array<{
    objectCode: string;
    metricKind?: "BASE" | "DERIVED" | null;
    aggregation?: SemanticAggregationKind | null;
    formula?: string | null;
    valueType?: string | null;
    sensitivityTier?: string | null;
    compatibleDimensions?: string[];
    expressionSql?: string | null;
  }>;
  compatibleDimensions: Array<{
    objectCode: string;
    valueType?: string | null;
    timeGrains?: string[];
    sensitivityTier?: string | null;
  }>;
  filterableAttributes: Array<{
    objectCode: string;
    valueType?: string | null;
    sensitivityTier?: string | null;
  }>;
}

export interface OssieImportResult {
  status: "OK" | "ERROR";
  profileVersion: string;
  ontologyDefinition?: Record<string, unknown> | null;
  mappingSet?: Record<string, unknown> | null;
  ontologySnapshot?: OntologySnapshot | null;
  physicalSchema: PhysicalSchema;
  snapshotDigest?: string | null;
  diagnostics: SemanticDiagnostic[];
}

export interface SemanticOrderByRequest {
  objectCode: string;
  direction?: "ASC" | "DESC";
}

export interface SemanticQuery {
  queryId?: string;
  metrics: string[];
  dimensions?: SemanticDimensionRequest[];
  filters?: SemanticFilter[];
  orderBy?: SemanticOrderByRequest[];
  limit?: number | null;
  plannerMode?: SemanticPlannerMode | null;
  parameterMode?: SemanticParameterMode | null;
}

export interface SemanticDiagnostic {
  code: string;
  severity: "ERROR" | "WARNING" | "INFO";
  message: string;
  objectCode?: string | null;
  suggestions?: string[];
  details?: Record<string, unknown> | null;
}

export interface SemanticPolicyViolation {
  code: string;
  message: string;
  physicalColumn?: string | null;
  label?: string | null;
  policyRule?: string | null;
}

export interface PrepareSemanticSnapshotRequest {
  ontologySnapshot: OntologySnapshot;
  physicalSchema: PhysicalSchema;
  policySnapshot?: Record<string, unknown> | null;
}

export interface PrepareSemanticSnapshotResult {
  status: "OK" | "ERROR";
  handle: string | null;
  snapshotId?: string;
  dialect?: string;
  snapshotDigest?: string;
  policyDigest?: string | null;
  catalogDigest?: string;
  logicalTableCount?: number;
  objectCount?: number;
  mappingCount?: number;
  linkCount?: number;
  objectLineage?: Record<string, string[]>;
  diagnostics: SemanticDiagnostic[];
  params?: SqlParam[];
  inputRequired?: InputRequiredHint | null;
}

export interface CompileSemanticQueryRequest {
  handle: string;
  query: SemanticQuery;
  principal?: Record<string, unknown> | null;
  compileMode?: SemanticCompileMode | null;
  expectedPolicyDigest?: string | null;
}

export interface CompileSemanticResult {
  status: "OK" | "DENIED" | "ERROR";
  dialect: string;
  sql: string | null;
  planSummary: {
    strategy: string;
    ctes: string[];
    tablesUsed: string[];
  };
  lineage: {
    physicalColumns: string[];
    maxSensitivity: string | null;
  };
  policyDecision: {
    allowed: boolean;
    violations: SemanticPolicyViolation[];
    evaluationStatus?: SemanticPolicyEvaluationStatus;
    policyDigest?: string | null;
    catalogDigest?: string | null;
    principalId?: string | null;
  };
  diagnostics: SemanticDiagnostic[];
  params?: SqlParam[];
  inputRequired?: InputRequiredHint | null;
}

export interface SqlWardWasmInstance {
  promoted: true;
  maxInputBytes: number;
  maxDbtInputBytes: number;

  /** Return runtime version, supported dialects, and input byte ceilings. */
  versionInfo(): WasmVersionInfo;

  /**
   * Extract deterministic column-level SQL lineage (`DIRECT` / `INDIRECT` edges) offline.
   *
   * @example
   * ```ts
   * const res = sw.parseColumn({
   *   dialect: "postgres",
   *   sql: "INSERT INTO dws.orders (id, net) SELECT id, amount - discount FROM ods.orders",
   * });
   * console.log(res.status, res.statements[0].edges);
   * ```
   */
  parseColumn(request: ParseColumnRequest | string): ParseColumnResult;

  /**
   * Evaluate fail-closed M6 SQL security policy (read-only/analysis/custom profiles,
   * writable-CTE/DDL/dynamic-SQL/locking rejection, `SELECT *` expansion, and
   * transitive view/CTE column ACLs).
   *
   * For multi-request AI gateways, prefer {@link preparePolicySnapshot} once at startup
   * plus {@link evaluatePolicyPrepared} per request.
   *
   * @example
   * ```ts
   * const decision = sw.evaluatePolicy({
   *   dialect: "postgres",
   *   sql: "WITH c AS (SELECT id, dept, ssn AS ref_key FROM hr.employees) SELECT id, dept FROM c WHERE ref_key LIKE '320%'",
   *   snapshot: {
   *     policyId: "pol-ro-pii",
   *     policyVersion: "1.0.0",
   *     profile: "read-only",
   *     deniedLabels: ["PII", "COMPENSATION"],
   *     allowedRoles: ["analyst"],
   *     allowedTenants: ["tenant-a"],
   *     enforceColumnAcl: true,
   *     relations: {
   *       "hr.employees": {
   *         kind: "table",
   *         sensitivityLabels: [],
   *         columns: ["id", "dept", "ssn", "salary"],
   *         columnLabels: { ssn: ["PII"], salary: ["COMPENSATION"] },
   *       },
   *     },
   *   },
   *   principal: { principalId: "u1", tenantId: "tenant-a", roles: ["analyst"] },
   * });
   * // decision.decision === "DENY"
   * // decision.reasonCodes -> ["POLICY_DENIED_SENSITIVITY_LABEL"]
   * ```
   */
  evaluatePolicy(request: PolicyEvaluationRequest | string): PolicyDecisionReport;

  /**
   * Compile and cache a trusted `PolicySnapshot` in WASM memory once at startup
   * for low-latency per-request evaluation via {@link evaluatePolicyPrepared}.
   *
   * @example
   * ```ts
   * const { handle } = sw.preparePolicySnapshot({
   *   tenantId: "t1",
   *   snapshot: trustedGovernanceSnapshot,
   * });
   * ```
   */
  preparePolicySnapshot(
    request: PreparePolicySnapshotRequest | Record<string, unknown> | string,
  ): PreparedPolicySnapshotResult;

  /**
   * Evaluate untrusted SQL against a cached prepared policy snapshot `handle`
   * using a gateway-verified `principal` (e.g. extracted from JWT/session).
   *
   * @example
   * ```ts
   * const gate = sw.evaluatePolicyPrepared({
   *   handle,
   *   dialect: "postgres",
   *   principal: { principalId: jwt.sub, tenantId: "t1", roles: ["analyst"] },
   *   sql: llmGeneratedSql,
   * });
   * ```
   */
  evaluatePolicyPrepared(
    request: PreparedPolicyEvaluationRequest | Record<string, unknown> | string,
  ): PolicyDecisionReport;

  /** Evict a cached prepared policy snapshot from WASM memory. */
  evictPolicySnapshot(request: Record<string, unknown> | string): Record<string, unknown>;

  /** Verify constant-time HMAC-SHA256 M6 policy decision receipts. */
  verifyReceipt(request: Record<string, unknown> | string): Record<string, unknown>;

  /** Verify sealed workflow evidence bundles. */
  verifyWorkflowEvidence(bundle: Record<string, unknown> | string): Record<string, unknown>;

  /** Schema-grounded column binding against a catalog snapshot (`binding-report/v1`). */
  bind(request: Record<string, unknown> | string): Record<string, unknown>;

  /**
   * Analyze a dbt project (`manifest.json` + optional `catalog.json` / `run_results.json`)
   * in a single WASM call with automatic lossless slimming (`slim: true` by default).
   * For large manifests (> 8 MiB after slimming), prefer {@link analyzeDbtBatched}.
   */
  analyzeDbt(request: DbtAnalysisRequest | string, options?: { slim?: boolean }): DbtProjectSnapshot;

  /**
   * Compute structural & column-level lineage diff between base and head dbt snapshots.
   *
   * @example
   * ```ts
   * const diff = sw.diffDbt({ base: baseSnap, head: headSnap });
   * console.log(diff.added_nodes, diff.removed_inferred_edges);
   * ```
   */
  diffDbt(request: DbtDiffRequest | string): DbtSnapshotDiff;

  /**
   * Compute bounded upstream/downstream blast-radius impact from a dbt node.
   *
   * @example
   * ```ts
   * const impact = sw.impactDbt({
   *   snapshot: headSnap,
   *   origin_node: "model.analytics.stg_orders",
   *   direction: "downstream",
   *   max_hops: 6,
   * });
   * ```
   */
  impactDbt(request: DbtImpactRequest | string): DbtImpactResult;

  /** Re-seal canonical `snapshot_id` and `evidence_id` digests on a dbt snapshot. */
  sealDbt(snapshot: DbtProjectSnapshot | Record<string, unknown> | string): DbtProjectSnapshot;

  /** Profile OMOP CDM 5.4 clinical lineage (`omop-lineage-profile/v1`). */
  profileOmop(request: Record<string, unknown> | string): Record<string, unknown>;

  /** Gate protected clinical column changes (`mapping-impact-analysis/v1`). */
  analyzeMappingImpact(request: Record<string, unknown> | string): Record<string, unknown>;

  /** Query sealed RobotDataOps artifact lineage impact (`robot-artifact-lineage/v1`). */
  queryRobotImpact(query: Record<string, unknown> | string): Record<string, unknown>;

  /** Verify offline HMAC-SHA256 control-plane entitlements (`control-plane-interop/v1`). */
  verifyInterop(request: Record<string, unknown> | string): Record<string, unknown>;


  /** Prepare and cache an immutable OntologySnapshot v1 against PhysicalSchema and optional PolicySnapshot. */
  prepareSemanticSnapshot(request: PrepareSemanticSnapshotRequest | string): PrepareSemanticSnapshotResult;
  prepareSemanticSnapshot(
    ontologySnapshot: OntologySnapshot,
    physicalSchema: PhysicalSchema,
    policySnapshot?: Record<string, unknown> | null,
  ): PrepareSemanticSnapshotResult;

  /** Deterministically compile a SemanticQuery IR against a prepared snapshot handle with lineage and policy enforcement. */
  compileSemanticQuery(request: CompileSemanticQueryRequest | string): CompileSemanticResult;
  compileSemanticQuery(
    handle: string,
    query: SemanticQuery,
    principal?: Record<string, unknown> | null,
  ): CompileSemanticResult;

  /** Evict a prepared semantic snapshot handle from WASM memory. */
  evictSemanticSnapshot(request: { handle: string } | string): { evicted: boolean; handle: string };

  /** Validate a versioned `TypedSchemaCatalog` (or adapt a legacy `PhysicalSchema`) and optionally check typed target write assignment. */
  validateTypedCatalog(request: Record<string, unknown> | string): Record<string, unknown>;

  /** Validate decoupled `(OntologyDefinition, TypedSchemaCatalog, SemanticMappingSet)` digests/references and optional v1 round-trip lowering. */
  validateDecoupledMapping(request: Record<string, unknown> | string): Record<string, unknown>;

  /** Validate and deterministically lower a typed `RelationalPlanIr` DAG into dialect SQL with IR column-level lineage. */
  lowerRelationalPlan(request: Record<string, unknown> | string): Record<string, unknown>;

  /** Offline Apache Ossie (0.2.x profile) importer producing decoupled ontology/mapping and v1 snapshot. */
  importApacheOssieModel(
    modelOrRequest: Record<string, unknown> | string,
    dialect?: string,
  ): OssieImportResult;

  /** Deterministic, byte-budgeted semantic context slicing for LLM structured output & MCP tools. */
  retrieveSemanticContext(
    requestOrHandle: string | SemanticContextRequest,
    options?: Omit<SemanticContextRequest, "handle">,
  ): SemanticContextSlice;

  /** Retrieve ranked, sensitivity-redacted semantic schema context for Text-to-SQL prompts. */
  reviewQuery(request: QueryReviewRequest): QueryReviewResult;
  extractQueryCandidate(request: QueryCandidateRequest): QueryCandidate;
  retrieveContext(request: Record<string, unknown> | string): Record<string, unknown>;

  /** Compute canonical SHA-256 lineage graph digest from column edges. */
  graphDigestFromEdges(edges: LineageEdge[] | string): string;

  /** Traverse downstream impacted columns from a `(table, column)` origin. */
  impactDownstream(edges: LineageEdge[] | string, originTable: string, originColumn: string): unknown;

  /** Traverse upstream source columns for a `(table, column)` target. */
  impactUpstream(edges: LineageEdge[] | string, originTable: string, originColumn: string): unknown;
}

export interface WasmWorkerOptions {
  timeoutMs?: number;
  signal?: AbortSignal;
  wasmPath?: string;
}

export type WasmWorkerOperation =
  | "graphDigest"
  | "impactDownstream"
  | "impactUpstream"
  | "parseColumn"
  | "evaluatePolicy"
  | "verifyReceipt"
  | "verifyWorkflowEvidence"
  | "bind"
  | "analyzeDbt"
  | "diffDbt"
  | "impactDbt"
  | "profileOmop"
  | "analyzeMappingImpact"
  | "queryRobotImpact"
  | "verifyInterop";

export function defaultWasmPath(): string;
export function sha256Hex(input: string | Uint8Array | ArrayBuffer): string;
export function canonicalSha256Hex(value: unknown): string;
export function edgeKey(edge: LineageEdge): string;
export function compareEdges(
  actual: LineageEdge[],
  expectedDirect: Omit<LineageEdge, "dependencyType">[],
  expectedIndirect: Omit<LineageEdge, "dependencyType">[],
): EdgeComparisonReport;

/**
 * Load and instantiate the bundled Pure-Rust `sqlward_wasm.wasm` module.
 *
 * @example
 * ```ts
 * import { instantiateWasm } from "@szdatatalk/sqlward";
 *
 * const sw = await instantiateWasm();
 * console.log(sw.versionInfo());
 * ```
 */
export function instantiateWasm(wasmSource?: string | Uint8Array | ArrayBuffer): Promise<SqlWardWasmInstance>;

/** Execute a bounded WASM operation inside an isolated Node Worker thread with timeout & AbortSignal support. */
export function runWasmWorker(
  operation: WasmWorkerOperation,
  payload: unknown,
  options?: WasmWorkerOptions,
): Promise<unknown>;

/** Losslessly strip non-lineage bulk fields from a dbt `manifest.json` while keeping DAG & compiled SQL intact. */
export function slimDbtManifest(
  manifest: Record<string, unknown> | string,
  options?: { includeCompiledCode?: boolean; onlyModelIds?: string[] | null },
): Record<string, unknown>;

/** Losslessly strip non-column metadata from a dbt `catalog.json`. */
export function slimDbtCatalog(
  catalog: Record<string, unknown> | string | null | undefined,
): Record<string, unknown> | null;

/**
 * Analyze arbitrary-size dbt projects offline with automatic lossless manifest slimming,
 * Worker batching, and bit-for-bit `snapshot_id` & `evidence_id` parity with single-shot analysis.
 *
 * @example
 * ```ts
 * import fs from "node:fs";
 * import { analyzeDbtBatched } from "@szdatatalk/sqlward";
 *
 * const snap = await analyzeDbtBatched(
 *   {
 *     manifest: fs.readFileSync("target/manifest.json", "utf8"),
 *     catalog: fs.readFileSync("target/catalog.json", "utf8"),
 *     analyze_sql: true,
 *   },
 *   { batchSize: 50, useWorker: true },
 * );
 * console.log(snap.snapshot_id, snap.edges.inferred.length);
 * ```
 */
export function analyzeDbtBatched(
  request: DbtAnalysisRequest,
  options?: WasmWorkerOptions & { batchSize?: number; maxBatchBytes?: number; useWorker?: boolean },
): Promise<DbtProjectSnapshot>;
