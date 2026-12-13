import { runQueryReview, extractQueryCandidate } from "./query-review.js";
/**
 * Offline Node & WASM runtime SDK (`@szdatatalk/sqlward`, v0.6.1).
 *
 * Zero Python dependency, zero compiler required at runtime, zero network access.
 * Executes `sqlward_wasm.wasm` directly in-process or inside a terminable
 * `node:worker_threads` Worker with 1 MiB byte bounds for single-SQL calls and
 * 8 MiB + lossless manifest slimming + automatic model batching for dbt projects.
 * Never executes SQL.
 */

import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";

export const PROMOTED = true;
export const CONTRACT_VERSION = "0.6.1";
export const MAX_WASM_INPUT_BYTES = 1_048_576;
export const MAX_WASM_DBT_INPUT_BYTES = 8 * 1_048_576;

const KNOWN_MANIFEST_KEYS = new Set([
  "metadata",
  "nodes",
  "sources",
  "macros",
  "docs",
  "exposures",
  "metrics",
  "groups",
  "selectors",
  "disabled",
  "parent_map",
  "child_map",
  "group_map",
  "saved_queries",
  "semantic_models",
  "unit_tests",
]);
const KNOWN_CATALOG_KEYS = new Set(["metadata", "nodes", "sources", "errors"]);
const sealWasmCache = new Map();

function getCachedSealWasm(wasmPath) {
  if (!sealWasmCache.has(wasmPath)) {
    const p = instantiateWasm(wasmPath).catch((err) => {
      sealWasmCache.delete(wasmPath);
      throw err;
    });
    sealWasmCache.set(wasmPath, p);
  }
  return sealWasmCache.get(wasmPath);
}

function computeArtifactOverride(rawInput, parsedObj, knownKeys) {
  let bytes;
  if (typeof rawInput === "string") {
    bytes = Buffer.from(rawInput, "utf8");
  } else {
    bytes = Buffer.from(JSON.stringify(sortJsonKeys(parsedObj)), "utf8");
  }
  let ignored = 0;
  for (const k of Object.keys(parsedObj)) {
    if (!knownKeys.has(k)) ignored += 1;
  }
  return {
    sha256: createHash("sha256").update(bytes).digest("hex"),
    size_bytes: bytes.byteLength,
    ignored_additive_fields: ignored,
  };
}

function collectCompiledSqlSha256(parsedManifest) {
  const out = new Map();
  for (const group of DBT_MANIFEST_GROUPS) {
    const grp = parsedManifest[group];
    if (!grp || typeof grp !== "object" || Array.isArray(grp)) continue;
    for (const [uid, entry] of Object.entries(grp)) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
      const c1 = typeof entry.compiled_code === "string" ? entry.compiled_code.trim() : "";
      const c2 = typeof entry.compiled_sql === "string" ? entry.compiled_sql.trim() : "";
      const sql = c1 || c2;
      if (sql) {
        out.set(uid, createHash("sha256").update(sql, "utf8").digest("hex"));
      }
    }
  }
  return out;
}

function cmpOptStr(a, b) {
  const aNull = a === null || a === undefined;
  const bNull = b === null || b === undefined;
  if (aNull && bNull) return 0;
  if (aNull) return -1;
  if (bNull) return 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

function cmpInferredEdge(a, b) {
  return (
    cmpOptStr(a.namespace, b.namespace) ||
    cmpOptStr(a.from_node, b.from_node) ||
    cmpOptStr(a.from_relation, b.from_relation) ||
    cmpOptStr(a.from_column, b.from_column) ||
    cmpOptStr(a.to_node, b.to_node) ||
    cmpOptStr(a.to_relation, b.to_relation) ||
    cmpOptStr(a.to_column, b.to_column) ||
    cmpOptStr(a.relation, b.relation) ||
    cmpOptStr(a.detail, b.detail) ||
    cmpOptStr(a.reason, b.reason) ||
    (a.masking_applied === b.masking_applied ? 0 : a.masking_applied ? 1 : -1)
  );
}

function cmpDiagnostic(a, b) {
  return (
    cmpOptStr(a.code, b.code) ||
    cmpOptStr(a.severity, b.severity) ||
    cmpOptStr(a.message, b.message) ||
    cmpOptStr(a.scope_id, b.scope_id)
  );
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const DBT_MANIFEST_GROUPS = [
  "nodes",
  "sources",
  "exposures",
  "metrics",
  "seeds",
  "snapshots",
  "semantic_models",
  "saved_queries",
  "unit_tests",
];

const DBT_METADATA_KEYS = [
  "dbt_schema_version",
  "dbt_version",
  "adapter_type",
  "project_id",
  "project_name",
  "target_name",
  "invocation_id",
  "generated_at",
];

export function defaultWasmPath() {
  if (process.env.SQLWARD_WASM_PATH) {
    return process.env.SQLWARD_WASM_PATH;
  }
  if (process.env.LINEAGEKIT_WASM_PATH) {
    return process.env.LINEAGEKIT_WASM_PATH;
  }
  const candidates = [
    path.resolve(__dirname, "wasm/sqlward_wasm.wasm"),
    path.resolve(__dirname, "sqlward_wasm.wasm"),
    path.resolve(__dirname, "../../evidence/phase2/artifacts/wasm/sqlward_wasm.wasm"),
    path.resolve(__dirname, "../../native/target/wasm32-unknown-unknown/release/sqlward_wasm.wasm"),
    path.resolve(__dirname, "../../native/target/wasm32-unknown-unknown/debug/sqlward_wasm.wasm"),
    path.resolve(__dirname, "../../evidence/phase2/artifacts/wasm/lineagekit_wasm.wasm"),
    path.resolve(__dirname, "../../native/target/wasm32-unknown-unknown/release/lineagekit_wasm.wasm"),
    path.resolve(__dirname, "../../native/target/wasm32-unknown-unknown/debug/lineagekit_wasm.wasm"),
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  return candidates[0];
}

function parseJsonObjectInput(value, fieldName) {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value;
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) {
      throw new TypeError(`INVALID_ARTIFACT_JSON: ${fieldName} string is empty`);
    }
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      throw new TypeError(`INVALID_ARTIFACT_JSON: ${fieldName} is not valid JSON (${err.message})`);
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new TypeError(`INVALID_ARTIFACT_JSON: ${fieldName} must decode to a JSON object`);
    }
    return parsed;
  }
  throw new TypeError(
    `INVALID_ARTIFACT_JSON: ${fieldName} must be a JSON object or JSON object string`,
  );
}

/**
 * Losslessly slim a dbt `manifest.json` (object or JSON string) by stripping
 * non-lineage bloat (raw_code, descriptions, docs, macros, meta, patch_path, etc.)
 * while preserving 100% of lineage, DAG, ephemeral CTE, and provenance fields.
 */
export function slimDbtManifest(manifestInput, options = {}) {
  const { includeCompiledCode = true, onlyModelIds = null } = options;
  const src = parseJsonObjectInput(manifestInput, "manifest");
  const out = {};

  if (src.metadata && typeof src.metadata === "object" && !Array.isArray(src.metadata)) {
    const meta = {};
    for (const k of DBT_METADATA_KEYS) {
      if (src.metadata[k] !== undefined && src.metadata[k] !== null) {
        meta[k] = src.metadata[k];
      }
    }
    out.metadata = meta;
  }

  if (src.parent_map && typeof src.parent_map === "object" && !Array.isArray(src.parent_map)) {
    out.parent_map = src.parent_map;
  }

  const modelFilter = onlyModelIds ? new Set(onlyModelIds) : null;

  for (const group of DBT_MANIFEST_GROUPS) {
    const grp = src[group];
    if (!grp || typeof grp !== "object" || Array.isArray(grp)) continue;
    const slimGroup = {};
    for (const [uid, entry] of Object.entries(grp)) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
      const slim = {};
      for (const k of [
        "unique_id",
        "resource_type",
        "name",
        "alias",
        "identifier",
        "database",
        "schema",
        "version",
        "latest_version",
        "original_file_path",
      ]) {
        if (entry[k] !== undefined && entry[k] !== null) slim[k] = entry[k];
      }
      if (entry.quoting && typeof entry.quoting === "object") {
        slim.quoting = {
          database: Boolean(entry.quoting.database),
          schema: Boolean(entry.quoting.schema),
          identifier: Boolean(entry.quoting.identifier),
        };
      }
      if (entry.config && typeof entry.config === "object" && entry.config.materialized) {
        slim.config = { materialized: entry.config.materialized };
      }
      if (entry.depends_on && Array.isArray(entry.depends_on.nodes)) {
        slim.depends_on = { nodes: entry.depends_on.nodes };
      }
      if (includeCompiledCode && (!modelFilter || modelFilter.has(uid))) {
        const sql = entry.compiled_code ?? entry.compiled_sql;
        if (typeof sql === "string" && sql.trim().length > 0) {
          slim.compiled_code = sql;
        }
      }
      slimGroup[uid] = slim;
    }
    out[group] = slimGroup;
  }

  return out;
}

/**
 * Losslessly slim a dbt `catalog.json` (object or JSON string) to only
 * relation metadata and column names required for schema grounding.
 */
export function slimDbtCatalog(catalogInput) {
  if (catalogInput === undefined || catalogInput === null) return null;
  const src = parseJsonObjectInput(catalogInput, "catalog");
  const out = {};
  if (src.metadata && typeof src.metadata === "object" && !Array.isArray(src.metadata)) {
    const meta = {};
    for (const k of DBT_METADATA_KEYS) {
      if (src.metadata[k] !== undefined && src.metadata[k] !== null) {
        meta[k] = src.metadata[k];
      }
    }
    out.metadata = meta;
  }
  for (const group of ["nodes", "sources"]) {
    const grp = src[group];
    if (!grp || typeof grp !== "object" || Array.isArray(grp)) continue;
    const slimGroup = {};
    for (const [uid, entry] of Object.entries(grp)) {
      if (!entry || typeof entry !== "object") continue;
      const m = entry.metadata && typeof entry.metadata === "object" ? entry.metadata : {};
      const cols = {};
      if (entry.columns && typeof entry.columns === "object") {
        for (const colName of Object.keys(entry.columns)) {
          cols[colName] = {};
        }
      }
      slimGroup[uid] = {
        metadata: {
          database: m.database ?? null,
          schema: m.schema ?? null,
          name: m.name ?? null,
        },
        columns: cols,
      };
    }
    out[group] = slimGroup;
  }
  return out;
}

function sortJsonKeys(v) {
  if (Array.isArray(v)) return v.map(sortJsonKeys);
  if (v && typeof v === "object") {
    const out = {};
    for (const k of Object.keys(v).sort()) {
      out[k] = sortJsonKeys(v[k]);
    }
    return out;
  }
  return v;
}

function canonicalSha256Hex(v) {
  return createHash("sha256").update(JSON.stringify(sortJsonKeys(v))).digest("hex");
}

export function edgeKey(edge) {
  return [
    edge.sourceTable,
    edge.sourceColumn,
    edge.targetTable,
    edge.targetColumn,
    edge.dependencyType,
    edge.relation,
    edge.maskingApplied === true ? "true" : "false",
  ].join("|");
}

export function compareEdges(actual, expectedDirect, expectedIndirect) {
  const expected = new Set([
    ...expectedDirect.map((e) =>
      edgeKey({ ...e, dependencyType: "Direct", maskingApplied: !!e.maskingApplied }),
    ),
    ...expectedIndirect.map((e) =>
      edgeKey({ ...e, dependencyType: "Indirect", maskingApplied: !!e.maskingApplied }),
    ),
  ]);
  const actualKeys = new Set(actual.map(edgeKey));
  const missing = [...expected].filter((k) => !actualKeys.has(k)).sort();
  const unexpected = [...actualKeys].filter((k) => !expected.has(k)).sort();
  return {
    matchCount: [...expected].filter((k) => actualKeys.has(k)).length,
    missingInActual: missing,
    unexpectedInActual: unexpected,
    isMatch: missing.length === 0 && unexpected.length === 0,
  };
}

function makeStubImports() {
  const noop = () => 0;
  const nsProxy = new Proxy(
    {},
    {
      get: () => noop,
    },
  );
  return new Proxy(
    {},
    {
      get: () => nsProxy,
    },
  );
}

/**
 * Instantiate `sqlward_wasm.wasm` from bytes or file path with zero external glue.
 */
export async function instantiateWasm(wasmSource = defaultWasmPath()) {
  const bytes =
    wasmSource instanceof Uint8Array || wasmSource instanceof ArrayBuffer
      ? wasmSource
      : fs.readFileSync(wasmSource);
  const { instance } = await WebAssembly.instantiate(bytes, makeStubImports());
  const ex = instance.exports;
  const wasmAlloc = ex.sw_wasm_alloc || ex.lk_wasm_alloc;
  const wasmDealloc = ex.sw_wasm_dealloc || ex.lk_wasm_dealloc;
  const wasmLastPtr = ex.sw_wasm_last_ptr || ex.lk_wasm_last_ptr;
  const wasmLastLen = ex.sw_wasm_last_len || ex.lk_wasm_last_len;
  const wasmMaxInputBytes = ex.sw_wasm_max_input_bytes || ex.lk_wasm_max_input_bytes;
  const wasmMaxDbtInputBytes = ex.sw_wasm_max_dbt_input_bytes;
  const wasmGraphDigest = ex.sw_wasm_graph_digest || ex.lk_wasm_graph_digest;
  const wasmImpactDownstream = ex.sw_wasm_impact_downstream || ex.lk_wasm_impact_downstream;
  const wasmImpactUpstream = ex.sw_wasm_impact_upstream || ex.lk_wasm_impact_upstream;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const maxDbtBytes =
    typeof wasmMaxDbtInputBytes === "function"
      ? Number(wasmMaxDbtInputBytes())
      : MAX_WASM_DBT_INPUT_BYTES;

  function writeUtf8(str, limitBytes = MAX_WASM_INPUT_BYTES) {
    const encoded = encoder.encode(str);
    if (encoded.byteLength > limitBytes) {
      throw new RangeError(
        `WASM_INPUT_TOO_LARGE: payload (${encoded.byteLength} bytes) exceeds ${limitBytes} byte limit`,
      );
    }
    if (encoded.byteLength === 0) {
      return { ptr: 0, len: 0 };
    }
    const ptr = wasmAlloc(encoded.byteLength);
    if (!ptr) {
      throw new RangeError("WASM_ALLOC_FAILED: allocation refused by linear-memory cap");
    }
    new Uint8Array(ex.memory.buffer, ptr, encoded.byteLength).set(encoded);
    return { ptr, len: encoded.byteLength };
  }

  function freeBuf({ ptr, len }) {
    if (ptr && len > 0) {
      wasmDealloc(ptr, len);
    }
  }

  function readLastResult() {
    const ptr = wasmLastPtr();
    const len = wasmLastLen();
    return decoder.decode(new Uint8Array(ex.memory.buffer, ptr, len));
  }

  function normalizeEdgesPayload(edges) {
    if (typeof edges === "string") return edges;
    if (!Array.isArray(edges)) return JSON.stringify(edges);
    return JSON.stringify(
      edges.map((e) => ({
        ...e,
        dependencyType:
          typeof e?.dependencyType === "string" ? e.dependencyType.toUpperCase() : e?.dependencyType,
      })),
    );
  }

  function callSingleJson(fn, payload, limitBytes = MAX_WASM_INPUT_BYTES) {
    if (typeof fn !== "function") {
      throw new Error("WASM_EXPORT_MISSING: rebuild sqlward_wasm.wasm >= 0.3.1");
    }
    const json = typeof payload === "string" ? payload : JSON.stringify(payload);
    const buf = writeUtf8(json, limitBytes);
    try {
      const rc = fn(buf.ptr, buf.len);
      const text = readLastResult();
      if (rc !== 0) throw new Error(text);
      return JSON.parse(text);
    } finally {
      freeBuf(buf);
    }
  }

  return {
    promoted: true,
    maxInputBytes: Number(wasmMaxInputBytes()),
    maxDbtInputBytes: maxDbtBytes,
    versionInfo() {
      if (typeof ex.sw_wasm_version_info !== "function") {
        return { version: CONTRACT_VERSION, promoted: true, sqlParseInWasm: false };
      }
      const rc = ex.sw_wasm_version_info();
      const text = readLastResult();
      if (rc !== 0) throw new Error(text);
      return JSON.parse(text);
    },
    parseColumn(request) {
      return callSingleJson(ex.sw_wasm_parse_column, request);
    },
    evaluatePolicy(request) {
      return callSingleJson(ex.sw_wasm_policy_eval, request);
    },
    preparePolicySnapshot(request) {
      return callSingleJson(ex.sw_wasm_prepare_policy, request);
    },
    evaluatePolicyPrepared(request) {
      return callSingleJson(ex.sw_wasm_policy_eval_prepared, request);
    },
    evictPolicySnapshot(request) {
      return callSingleJson(ex.sw_wasm_evict_policy, request);
    },
    prepareSemanticSnapshot(requestOrOntology, physicalSchema, policySnapshot) {
      let payload = requestOrOntology;
      if (
        arguments.length >= 2 ||
        (requestOrOntology &&
          typeof requestOrOntology === "object" &&
          !("ontologySnapshot" in requestOrOntology) &&
          "schemaVersion" in requestOrOntology)
      ) {
        payload = {
          ontologySnapshot: requestOrOntology,
          physicalSchema: physicalSchema ?? {},
          ...(policySnapshot !== undefined ? { policySnapshot } : {}),
        };
      }
      return callSingleJson(ex.sw_wasm_prepare_semantic_snapshot, payload);
    },
    compileSemanticQuery(requestOrHandle, query, principal) {
      let payload = requestOrHandle;
      if (typeof requestOrHandle === "string" && arguments.length >= 2) {
        payload = {
          handle: requestOrHandle,
          query,
          ...(principal !== undefined ? { principal } : {}),
        };
      }
      return callSingleJson(ex.sw_wasm_compile_semantic_query, payload);
    },
    evictSemanticSnapshot(requestOrHandle) {
      const payload =
        typeof requestOrHandle === "string" ? { handle: requestOrHandle } : requestOrHandle;
      return callSingleJson(ex.sw_wasm_evict_semantic_snapshot, payload);
    },
    validateTypedCatalog(request) {
      return callSingleJson(ex.sw_wasm_validate_typed_catalog, request);
    },
    validateDecoupledMapping(request) {
      return callSingleJson(ex.sw_wasm_validate_decoupled_mapping, request);
    },
    lowerRelationalPlan(request) {
      return callSingleJson(ex.sw_wasm_lower_relational_plan, request);
    },
    verifyReceipt(request) {
      return callSingleJson(ex.sw_wasm_receipt_verify, request);
    },
    verifyWorkflowEvidence(bundle) {
      return callSingleJson(ex.sw_wasm_workflow_verify, bundle);
    },
    bind(request) {
      return callSingleJson(ex.sw_wasm_bind, request);
    },
    analyzeDbt(request, options = {}) {
      const { slim = true } = options;
      let payload = request;
      if (slim && request && typeof request === "object" && !Array.isArray(request)) {
        const prepared = { ...request };
        const existingOverrides = prepared.artifact_overrides ?? prepared.artifactOverrides;
        const overrides =
          existingOverrides && typeof existingOverrides === "object"
            ? { ...existingOverrides }
            : {};
        if (prepared.manifest !== undefined) {
          const parsedManifest = parseJsonObjectInput(prepared.manifest, "manifest");
          if (!overrides.manifest) {
            overrides.manifest = computeArtifactOverride(
              prepared.manifest,
              parsedManifest,
              KNOWN_MANIFEST_KEYS,
            );
          }
          prepared.manifest = slimDbtManifest(parsedManifest);
        }
        if (prepared.catalog !== undefined && prepared.catalog !== null) {
          const parsedCatalog = parseJsonObjectInput(prepared.catalog, "catalog");
          if (!overrides.catalog) {
            overrides.catalog = computeArtifactOverride(
              prepared.catalog,
              parsedCatalog,
              KNOWN_CATALOG_KEYS,
            );
          }
          prepared.catalog = slimDbtCatalog(parsedCatalog);
        }
        if (Object.keys(overrides).length > 0) {
          delete prepared.artifactOverrides;
          prepared.artifact_overrides = overrides;
        }
        payload = prepared;
      }
      return callSingleJson(ex.sw_wasm_dbt_analyze, payload, maxDbtBytes);
    },
    diffDbt(request) {
      return callSingleJson(ex.sw_wasm_dbt_diff, request, maxDbtBytes);
    },
    impactDbt(request) {
      return callSingleJson(ex.sw_wasm_dbt_impact, request, maxDbtBytes);
    },
    sealDbt(snapshot) {
      return callSingleJson(ex.sw_wasm_dbt_seal, snapshot, maxDbtBytes);
    },
    profileOmop(request) {
      return callSingleJson(ex.sw_wasm_omop_profile, request);
    },
    analyzeMappingImpact(request) {
      return callSingleJson(ex.sw_wasm_mapping_impact, request);
    },
    queryRobotImpact(query) {
      return callSingleJson(ex.sw_wasm_robot_impact, query);
    },
    verifyInterop(request) {
      return callSingleJson(ex.sw_wasm_interop_verify, request);
    },
    reviewQuery(request) {
      return runQueryReview(request, payload => callSingleJson(ex.sw_wasm_query_facts, payload));
    },
    extractQueryCandidate(request) {
      return extractQueryCandidate(request, payload => callSingleJson(ex.sw_wasm_query_facts, payload));
    },
    retrieveContext(request) {
      return callSingleJson(ex.sw_wasm_context_retrieve, request);
    },
    graphDigestFromEdges(edges) {
      const json = normalizeEdgesPayload(edges);
      const buf = writeUtf8(json);
      try {
        const rc = wasmGraphDigest(buf.ptr, buf.len);
        const text = readLastResult();
        if (rc !== 0) throw new Error(text);
        return text;
      } finally {
        freeBuf(buf);
      }
    },
    impactDownstream(edges, originTable, originColumn) {
      const json = normalizeEdgesPayload(edges);
      const bEdges = writeUtf8(json);
      const bTbl = writeUtf8(originTable);
      const bCol = writeUtf8(originColumn);
      try {
        const rc = wasmImpactDownstream(
          bEdges.ptr,
          bEdges.len,
          bTbl.ptr,
          bTbl.len,
          bCol.ptr,
          bCol.len,
        );
        const text = readLastResult();
        if (rc !== 0) throw new Error(text);
        return JSON.parse(text);
      } finally {
        freeBuf(bEdges);
        freeBuf(bTbl);
        freeBuf(bCol);
      }
    },
    impactUpstream(edges, originTable, originColumn) {
      const json = normalizeEdgesPayload(edges);
      const bEdges = writeUtf8(json);
      const bTbl = writeUtf8(originTable);
      const bCol = writeUtf8(originColumn);
      try {
        const rc = wasmImpactUpstream(
          bEdges.ptr,
          bEdges.len,
          bTbl.ptr,
          bTbl.len,
          bCol.ptr,
          bCol.len,
        );
        const text = readLastResult();
        if (rc !== 0) throw new Error(text);
        return JSON.parse(text);
      } finally {
        freeBuf(bEdges);
        freeBuf(bTbl);
        freeBuf(bCol);
      }
    },
  };
}

/**
 * Execute WASM analysis inside a terminable worker thread (`AbortSignal` + `timeoutMs`).
 * Worker exits after each call so WASM linear memory is fully reclaimed by the OS.
 */
export function runWasmWorker(operation, payload, options = {}) {
  const { timeoutMs = 5000, signal, wasmPath = defaultWasmPath() } = options;
  const workerScript = path.join(__dirname, "wasm-worker.js");
  const isDbtOp =
    operation === "analyzeDbt" || operation === "diffDbt" || operation === "impactDbt";
  const maxBytes = isDbtOp ? MAX_WASM_DBT_INPUT_BYTES : MAX_WASM_INPUT_BYTES;

  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error("WASM_CANCELLED"));
      return;
    }
    const rawJson =
      typeof payload === "string"
        ? payload
        : typeof payload?.edges === "string"
          ? payload.edges
          : JSON.stringify(payload ?? {});
    if (Buffer.byteLength(rawJson, "utf8") > maxBytes) {
      reject(new RangeError(`WASM_INPUT_TOO_LARGE: payload exceeds ${maxBytes} byte limit`));
      return;
    }

    const worker = new Worker(workerScript, {
      workerData: { operation, payload, wasmPath },
      execArgv: [],
    });
    let settled = false;
    let cancelReason = null;

    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal) signal.removeEventListener("abort", onAbort);
      if (err) reject(err);
      else resolve(val);
    };

    const onAbort = () => {
      cancelReason = "WASM_CANCELLED";
      worker.terminate().finally(() => finish(new Error("WASM_CANCELLED")));
    };
    if (signal) signal.addEventListener("abort", onAbort, { once: true });

    const timer = setTimeout(() => {
      cancelReason = "WASM_TIMEOUT";
      worker.terminate().finally(() => finish(new Error("WASM_TIMEOUT")));
    }, timeoutMs);

    worker.once("message", (msg) => {
      if (cancelReason) {
        finish(new Error(cancelReason));
        return;
      }
      if (msg?.ok) finish(null, msg.result);
      else finish(new Error(msg?.error || "WASM_WORKER_ERROR"));
    });
    worker.once("error", (err) => {
      if (cancelReason) finish(new Error(cancelReason));
      else finish(err);
    });
    worker.once("exit", (code) => {
      if (!settled) {
        if (cancelReason) finish(new Error(cancelReason));
        else if (code !== 0) finish(new Error(`WASM_WORKER_EXIT_${code}`));
      }
    });
  });
}

/**
 * Analyze an arbitrarily large dbt project in pure WASM via lossless manifest slimming
 * plus automatic chunked SQL inference (optional per-batch Worker isolation so WASM
 * linear memory never accumulates across batches).
 */
export async function analyzeDbtBatched(request, options = {}) {
  const {
    wasmPath = defaultWasmPath(),
    batchSize = 50,
    maxBatchBytes = 4 * 1_048_576,
    useWorker = true,
    timeoutMs = 30_000,
    signal,
  } = options;

  if (!request || typeof request !== "object" || Array.isArray(request)) {
    throw new TypeError("INVALID_REQUEST: analyzeDbtBatched requires a request object");
  }
  const parsedManifest = parseJsonObjectInput(request.manifest, "manifest");
  const parsedCatalog =
    request.catalog !== undefined && request.catalog !== null
      ? parseJsonObjectInput(request.catalog, "catalog")
      : null;
  const slimmedFull = slimDbtManifest(parsedManifest, { includeCompiledCode: true });
  const slimmedCatalog = parsedCatalog !== null ? slimDbtCatalog(parsedCatalog) : null;

  const existingOverrides = request.artifact_overrides ?? request.artifactOverrides;
  const artifactOverrides = {
    ...(existingOverrides && typeof existingOverrides === "object" ? existingOverrides : {}),
  };
  if (!artifactOverrides.manifest) {
    artifactOverrides.manifest = computeArtifactOverride(
      request.manifest,
      parsedManifest,
      KNOWN_MANIFEST_KEYS,
    );
  }
  if (parsedCatalog !== null && !artifactOverrides.catalog) {
    artifactOverrides.catalog = computeArtifactOverride(
      request.catalog,
      parsedCatalog,
      KNOWN_CATALOG_KEYS,
    );
  }

  const analyzeSql = request.analyze_sql ?? request.analyzeSql ?? true;
  const sqlModelIds = [];
  if (analyzeSql && slimmedFull.nodes && typeof slimmedFull.nodes === "object") {
    for (const [uid, entry] of Object.entries(slimmedFull.nodes)) {
      const rtype = entry.resource_type || "model";
      const isEph = entry.config?.materialized === "ephemeral";
      const sql = entry.compiled_code || entry.compiled_sql;
      if (rtype === "model" && !isEph && typeof sql === "string" && sql.trim().length > 0) {
        sqlModelIds.push(uid);
      }
    }
  }
  sqlModelIds.sort();

  const {
    manifest: _m,
    catalog: _c,
    analyzeSql: _as1,
    analyze_sql: _as2,
    runResults: reqRunResultsCamel,
    run_results: reqRunResultsSnake,
    modelIds: _mi1,
    model_ids: _mi2,
    artifactOverrides: _ao1,
    artifact_overrides: _ao2,
    ...restReq
  } = request;
  const runResultsVal = reqRunResultsSnake ?? reqRunResultsCamel ?? null;

  const baseReq = {
    ...restReq,
    manifest: slimmedFull,
    ...(slimmedCatalog !== null ? { catalog: slimmedCatalog } : {}),
    ...(runResultsVal !== null ? { run_results: runResultsVal } : {}),
    artifact_overrides: artifactOverrides,
    analyze_sql: analyzeSql,
  };

  const singleBytes = Buffer.byteLength(JSON.stringify(baseReq), "utf8");
  const execOne = async (payload) => {
    if (useWorker) {
      return runWasmWorker("analyzeDbt", payload, { wasmPath, timeoutMs, signal });
    }
    const wasm = await instantiateWasm(wasmPath);
    return wasm.analyzeDbt(payload, { slim: false });
  };

  if (!analyzeSql || (sqlModelIds.length <= batchSize && singleBytes <= maxBatchBytes)) {
    return execOne(baseReq);
  }

  // Pass 1: DAG skeleton without compiled_code (fast, tiny linear memory footprint),
  // anchored to the original raw artifact provenance overrides.
  const skeletonManifest = slimDbtManifest(parsedManifest, { includeCompiledCode: false });
  const skeleton = await execOne({
    ...restReq,
    manifest: skeletonManifest,
    ...(slimmedCatalog !== null ? { catalog: slimmedCatalog } : {}),
    ...(runResultsVal !== null ? { run_results: runResultsVal } : {}),
    artifact_overrides: artifactOverrides,
    analyze_sql: false,
  });

  // Preserve compiled_sql_sha256 for ALL nodes (including ephemeral models, snapshots, tests)
  const compiledSqlShaByUid = collectCompiledSqlSha256(parsedManifest);

  // Pass 2: Partition SQL models into bounded batches (both count & byte capped)
  const batches = [];
  let current = [];
  let currentSqlBytes = 0;
  const skeletonBytes = Buffer.byteLength(JSON.stringify(skeletonManifest), "utf8");
  const catalogBytes = slimmedCatalog
    ? Buffer.byteLength(JSON.stringify(slimmedCatalog), "utf8")
    : 0;
  const fixedOverhead = skeletonBytes + catalogBytes + 16_384;
  const sqlBudgetPerBatch = Math.max(256 * 1024, maxBatchBytes - fixedOverhead);

  for (const uid of sqlModelIds) {
    const sqlLen = Buffer.byteLength(slimmedFull.nodes[uid].compiled_code || "", "utf8");
    if (
      current.length > 0 &&
      (current.length >= batchSize || currentSqlBytes + sqlLen > sqlBudgetPerBatch)
    ) {
      batches.push(current);
      current = [];
      currentSqlBytes = 0;
    }
    current.push(uid);
    currentSqlBytes += sqlLen;
  }
  if (current.length > 0) batches.push(current);

  const inferredMap = new Map();
  const diagMap = new Map();
  const scopeMap = new Map();
  const nodePatchMap = new Map();

  for (const d of skeleton.diagnostics || []) {
    diagMap.set(`${d.code}|${d.severity}|${d.scope_id ?? ""}|${d.message}`, d);
  }

  for (const batchIds of batches) {
    const batchManifest = slimDbtManifest(parsedManifest, {
      includeCompiledCode: true,
      onlyModelIds: batchIds,
    });
    const part = await execOne({
      ...restReq,
      manifest: batchManifest,
      ...(slimmedCatalog !== null ? { catalog: slimmedCatalog } : {}),
      run_results: null,
      sources: null,
      analyze_sql: true,
      model_ids: batchIds,
    });

    for (const e of part.edges?.inferred || []) {
      const k = JSON.stringify([
        e.from_node,
        e.from_relation,
        e.from_column,
        e.to_node,
        e.to_relation,
        e.to_column,
        e.relation,
        e.detail,
        e.reason,
        e.masking_applied,
      ]);
      inferredMap.set(k, e);
    }
    for (const d of part.diagnostics || []) {
      diagMap.set(`${d.code}|${d.severity}|${d.scope_id ?? ""}|${d.message}`, d);
    }
    for (const s of part.completeness?.scopes || []) {
      scopeMap.set(s.scope_id, s);
    }
    for (const n of part.nodes || []) {
      if (batchIds.includes(n.unique_id)) {
        nodePatchMap.set(n.unique_id, {
          compiled_sql_sha256: n.compiled_sql_sha256,
          ephemeral_resolution: n.ephemeral_resolution,
        });
      }
    }
  }

  // Merge deterministically back into skeleton
  const mergedNodes = (skeleton.nodes || []).map((n) => {
    const patch = nodePatchMap.get(n.unique_id);
    const fullSha = compiledSqlShaByUid.get(n.unique_id) ?? null;
    if (patch) {
      return {
        ...n,
        ...patch,
        compiled_sql_sha256: patch.compiled_sql_sha256 ?? fullSha,
      };
    }
    return fullSha !== null ? { ...n, compiled_sql_sha256: fullSha } : n;
  });
  const mergedInferred = [...inferredMap.values()].sort(cmpInferredEdge);
  const mergedDiagnostics = [...diagMap.values()].sort(cmpDiagnostic);
  const mergedScopes = [...scopeMap.values()].sort((a, b) =>
    a.scope_id < b.scope_id ? -1 : a.scope_id > b.scope_id ? 1 : 0,
  );

  const hasErrors = mergedDiagnostics.some((d) => d.severity === "ERROR");
  const hasInconclusive =
    mergedScopes.some((s) => s.level === "inconclusive") ||
    mergedDiagnostics.some((d) => d.severity === "INCONCLUSIVE");
  const catalogPresent = Boolean(skeleton.completeness?.catalog_present);
  const capabilityGaps = catalogPresent ? [] : ["CATALOG_ABSENT"];

  const mergedEdges = {
    declared: skeleton.edges?.declared || [],
    inferred: mergedInferred,
  };
  const mergedCompleteness = {
    ...skeleton.completeness,
    overall: hasInconclusive ? "inconclusive" : catalogPresent ? "complete" : "partial",
    requires_caller_acceptance: hasInconclusive || !catalogPresent,
    capability_gaps: capabilityGaps,
    scopes: mergedScopes,
  };
  const mergedSnapshot = {
    ...skeleton,
    status: hasErrors ? "ERROR" : hasInconclusive ? "INCONCLUSIVE" : "OK",
    nodes: mergedNodes,
    edges: mergedEdges,
    completeness: mergedCompleteness,
    diagnostics: mergedDiagnostics,
    protected_decision_allowed: !hasErrors && !hasInconclusive && catalogPresent,
  };

  // Seal in-process with Rust WASM (2–5 ms, zero Worker spawn overhead) so canonical sorting,
  // float serialization, snapshot_id, and evidence_id match single-shot byte-for-byte.
  const sealWasm = await getCachedSealWasm(wasmPath);
  return sealWasm.sealDbt(mergedSnapshot);
}
