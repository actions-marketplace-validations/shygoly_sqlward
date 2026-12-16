/**
 * Runtime-agnostic WebAssembly core for SqlWard (`@szdatatalk/sqlward`).
 *
 * Uses standard Web/ECMAScript APIs only (WebAssembly, TextEncoder, TextDecoder,
 * Uint8Array, ArrayBuffer, DataView, Response, URL) so browsers, Web Workers,
 * Vite/Rollup/esbuild bundlers, Deno, Bun, and Edge runtimes can import it
 * without polyfills. Never executes SQL.
 */

import { runQueryReview, extractQueryCandidate } from "./query-review.js";

export const PROMOTED = true;
export const CONTRACT_VERSION = "0.7.0";
export const MAX_WASM_INPUT_BYTES = 1_048_576;
export const MAX_WASM_DBT_INPUT_BYTES = 8 * 1_048_576;

export const KNOWN_MANIFEST_KEYS = new Set([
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
export const KNOWN_CATALOG_KEYS = new Set(["metadata", "nodes", "sources", "errors"]);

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

const sharedEncoder = new TextEncoder();
const sharedDecoder = new TextDecoder("utf-8", { fatal: true });

export function utf8Bytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  return sharedEncoder.encode(String(input));
}

export function utf8ByteLength(str) {
  return sharedEncoder.encode(String(str)).byteLength;
}

// FIPS 180-4 SHA-256 round constants (first 32 bits of fractional parts of cube roots of first 64 primes)
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/**
 * Pure-JS synchronous FIPS 180-4 SHA-256 hex digest (bit-for-bit identical to crypto.createHash('sha256')).
 */
export function sha256Hex(input) {
  const bytes = utf8Bytes(input);
  const bitLenHi = Math.floor((bytes.byteLength * 8) / 0x100000000);
  const bitLenLo = (bytes.byteLength * 8) >>> 0;

  // Pad with 0x80, zero bytes, and 64-bit big-endian bit length
  const paddedLen = (((bytes.byteLength + 9 + 63) >> 6) << 6);
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.byteLength] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, bitLenHi, false);
  view.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 =
        ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^
        ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^
        (w[i - 15] >>> 3);
      const s1 =
        ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^
        ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^
        (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((n) => n.toString(16).padStart(8, "0"))
    .join("");
}

export function sortJsonKeys(v) {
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

export function canonicalSha256Hex(v) {
  return sha256Hex(JSON.stringify(sortJsonKeys(v)));
}

export function parseJsonObjectInput(value, fieldName) {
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

export function computeArtifactOverride(rawInput, parsedObj, knownKeys) {
  const bytes =
    typeof rawInput === "string"
      ? utf8Bytes(rawInput)
      : utf8Bytes(JSON.stringify(sortJsonKeys(parsedObj)));
  let ignored = 0;
  for (const k of Object.keys(parsedObj)) {
    if (!knownKeys.has(k)) ignored += 1;
  }
  return {
    sha256: sha256Hex(bytes),
    size_bytes: bytes.byteLength,
    ignored_additive_fields: ignored,
  };
}

export function collectCompiledSqlSha256(parsedManifest) {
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
        out.set(uid, sha256Hex(sql));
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

export function makeStubImports() {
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
 * Wrap a compiled `WebAssembly.Instance` into the full SqlWard WASM runtime facade.
 */
export function createWasmFacade(instance) {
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
  const maxDbtBytes =
    typeof wasmMaxDbtInputBytes === "function"
      ? Number(wasmMaxDbtInputBytes())
      : MAX_WASM_DBT_INPUT_BYTES;

  function writeUtf8(str, limitBytes = MAX_WASM_INPUT_BYTES) {
    const encoded = sharedEncoder.encode(str);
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
    return sharedDecoder.decode(new Uint8Array(ex.memory.buffer, ptr, len));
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
    importApacheOssieModel(modelOrRequest, dialect) {
      let payload = modelOrRequest;
      if (
        arguments.length >= 2 ||
        (modelOrRequest &&
          typeof modelOrRequest === "object" &&
          !("model" in modelOrRequest))
      ) {
        payload = {
          model: modelOrRequest,
          ...(dialect !== undefined ? { dialect } : {}),
        };
      }
      return callSingleJson(ex.sw_wasm_import_apache_ossie, payload);
    },
    retrieveSemanticContext(requestOrHandle, options) {
      let payload = requestOrHandle;
      if (typeof requestOrHandle === "string") {
        payload = { handle: requestOrHandle, ...(options || {}) };
      }
      return callSingleJson(ex.sw_wasm_retrieve_semantic_context, payload);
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
      return runQueryReview(request, (payload) => callSingleJson(ex.sw_wasm_query_facts, payload));
    },
    extractQueryCandidate(request) {
      return extractQueryCandidate(request, (payload) =>
        callSingleJson(ex.sw_wasm_query_facts, payload),
      );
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

function isResponseLike(v) {
  return (
    v !== null &&
    typeof v === "object" &&
    typeof v.arrayBuffer === "function" &&
    typeof v.ok === "boolean"
  );
}

async function instantiateFromResponse(response, imports) {
  if (!response.ok) {
    throw new Error(
      `WASM_FETCH_FAILED: HTTP ${response.status} ${response.statusText || ""}`.trim(),
    );
  }
  if (typeof WebAssembly.instantiateStreaming === "function") {
    const cloned = typeof response.clone === "function" ? response.clone() : null;
    try {
      const { instance } = await WebAssembly.instantiateStreaming(
        Promise.resolve(cloned || response),
        imports,
      );
      return createWasmFacade(instance);
    } catch {
      if (!cloned) {
        throw new Error(
          "WASM_STREAMING_FAILED: instantiateStreaming failed and Response is not cloneable",
        );
      }
      // Fall back deterministically to ArrayBuffer instantiation (e.g., server MIME != application/wasm)
    }
  }
  const bytes = await response.arrayBuffer();
  const { instance } = await WebAssembly.instantiate(bytes, imports);
  return createWasmFacade(instance);
}

/**
 * Runtime-agnostic WebAssembly instantiation for browsers, Web Workers, and Edge runtimes.
 * Requires an explicit `wasmSource` (fail-closed if omitted).
 */
export async function instantiateWasmFromSource(wasmSource) {
  if (wasmSource === undefined || wasmSource === null) {
    throw new TypeError(
      "WASM_SOURCE_REQUIRED: provide Uint8Array, ArrayBuffer, WebAssembly.Module, Response, Promise<Response>, URL, or string URL",
    );
  }
  const imports = makeStubImports();

  if (wasmSource instanceof WebAssembly.Module) {
    const instance = await WebAssembly.instantiate(wasmSource, imports);
    return createWasmFacade(instance);
  }
  if (wasmSource instanceof Uint8Array || wasmSource instanceof ArrayBuffer || ArrayBuffer.isView(wasmSource)) {
    const bytes =
      wasmSource instanceof ArrayBuffer
        ? wasmSource
        : new Uint8Array(wasmSource.buffer, wasmSource.byteOffset, wasmSource.byteLength);
    const { instance } = await WebAssembly.instantiate(bytes, imports);
    return createWasmFacade(instance);
  }
  if (isResponseLike(wasmSource)) {
    return instantiateFromResponse(wasmSource, imports);
  }
  if (typeof wasmSource === "object" && typeof wasmSource.then === "function") {
    const resolved = await wasmSource;
    if (isResponseLike(resolved)) {
      return instantiateFromResponse(resolved, imports);
    }
    return instantiateWasmFromSource(resolved);
  }
  if (typeof wasmSource === "string" || wasmSource instanceof URL) {
    if (typeof globalThis.fetch !== "function") {
      throw new Error(
        "WASM_FETCH_UNAVAILABLE: global fetch() is not available to load WASM URL; pass Uint8Array, ArrayBuffer, or WebAssembly.Module",
      );
    }
    const resp = await globalThis.fetch(wasmSource);
    return instantiateFromResponse(resp, imports);
  }

  throw new TypeError("WASM_SOURCE_UNSUPPORTED: unsupported wasmSource type");
}

/**
 * Runtime-agnostic lossless dbt manifest slimming and chunked batching.
 */
export async function analyzeDbtBatchedCore(request, { execOne, getSealWasm, batchSize = 50, maxBatchBytes = 4 * 1_048_576 }) {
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

  const singleBytes = utf8ByteLength(JSON.stringify(baseReq));
  if (!analyzeSql || (sqlModelIds.length <= batchSize && singleBytes <= maxBatchBytes)) {
    return execOne(baseReq);
  }

  const skeletonManifest = slimDbtManifest(parsedManifest, { includeCompiledCode: false });
  const skeleton = await execOne({
    ...restReq,
    manifest: skeletonManifest,
    ...(slimmedCatalog !== null ? { catalog: slimmedCatalog } : {}),
    ...(runResultsVal !== null ? { run_results: runResultsVal } : {}),
    artifact_overrides: artifactOverrides,
    analyze_sql: false,
  });

  const compiledSqlShaByUid = collectCompiledSqlSha256(parsedManifest);

  const batches = [];
  let current = [];
  let currentSqlBytes = 0;
  const skeletonBytes = utf8ByteLength(JSON.stringify(skeletonManifest));
  const catalogBytes = slimmedCatalog ? utf8ByteLength(JSON.stringify(slimmedCatalog)) : 0;
  const fixedOverhead = skeletonBytes + catalogBytes + 16_384;
  const sqlBudgetPerBatch = Math.max(256 * 1024, maxBatchBytes - fixedOverhead);

  for (const uid of sqlModelIds) {
    const sqlLen = utf8ByteLength(slimmedFull.nodes[uid].compiled_code || "");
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

  const sealWasm = await getSealWasm();
  return sealWasm.sealDbt(mergedSnapshot);
}
