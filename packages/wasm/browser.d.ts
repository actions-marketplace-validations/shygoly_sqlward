import type {
  EdgeComparisonReport,
  LineageEdge,
  SqlWardWasmInstance,
} from "./index.d.ts";

export type {
  CompileSemanticQueryRequest,
  CompileSemanticResult,
  EdgeComparisonReport,
  InputRequiredHint,
  LineageEdge,
  LogicalTable,
  OntologySnapshot,
  OssieImportResult,
  PhysicalSchema,
  PrepareSemanticSnapshotRequest,
  PrepareSemanticSnapshotResult,
  QueryCandidate,
  QueryCandidateRequest,
  QueryCatalog,
  QueryColumn,
  QueryDiagnostic,
  QueryKey,
  QueryRelationship,
  QueryReviewContext,
  QueryReviewRequest,
  QueryReviewResult,
  SemanticAdditivity,
  SemanticAggregationKind,
  SemanticCardinality,
  SemanticCompileMode,
  SemanticContextRequest,
  SemanticContextSlice,
  SemanticDiagnostic,
  SemanticDimensionRequest,
  SemanticFilter,
  SemanticFilterOp,
  SemanticJoinSpec,
  SemanticLink,
  SemanticMapping,
  SemanticMappingRole,
  SemanticObject,
  SemanticObjectSpec,
  SemanticObjectType,
  SemanticOrderByRequest,
  SemanticParameterMode,
  SemanticPlannerMode,
  SemanticPolicyEvaluationStatus,
  SemanticPolicyViolation,
  SemanticQuery,
  SemanticTableRole,
  SemanticTimeGrain,
  SemanticWeightingMode,
  SemanticWeightingSpec,
  SqlParam,
  SqlWardWasmInstance,
  WasmVersionInfo,
} from "./index.d.ts";

export type BrowserWasmSource =
  | Uint8Array
  | ArrayBuffer
  | WebAssembly.Module
  | Response
  | Promise<Response>
  | URL
  | string;

export declare const PROMOTED: true;
export declare const CONTRACT_VERSION: "0.7.0";
export declare const MAX_WASM_INPUT_BYTES: 1048576;
export declare const MAX_WASM_DBT_INPUT_BYTES: 8388608;

export declare function sha256Hex(input: string | Uint8Array | ArrayBuffer): string;
export declare function canonicalSha256Hex(value: unknown): string;
export declare function edgeKey(edge: LineageEdge): string;
export declare function compareEdges(
  actual: LineageEdge[],
  expectedDirect: Omit<LineageEdge, "dependencyType">[],
  expectedIndirect: Omit<LineageEdge, "dependencyType">[],
): EdgeComparisonReport;
export declare function instantiateWasm(
  wasmSource: BrowserWasmSource,
): Promise<SqlWardWasmInstance>;
export declare function slimDbtManifest(
  manifest: Record<string, unknown> | string,
  options?: { includeCompiledCode?: boolean; onlyModelIds?: string[] | null },
): Record<string, unknown>;
export declare function slimDbtCatalog(
  catalog: Record<string, unknown> | string | null | undefined,
): Record<string, unknown> | null;
export declare function analyzeDbtBatched(
  request: Record<string, unknown>,
  options: {
    wasm?: SqlWardWasmInstance;
    wasmSource?: BrowserWasmSource;
    batchSize?: number;
    maxBatchBytes?: number;
  },
): Promise<Record<string, unknown>>;
