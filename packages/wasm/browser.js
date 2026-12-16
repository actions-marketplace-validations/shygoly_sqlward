/**
 * Zero-Node Browser, Web Worker & Edge entry point for `@szdatatalk/sqlward`.
 *
 * Uses standard Web/ECMAScript APIs only (no host filesystem or worker-thread dependencies).
 * Never executes SQL.
 */

import {
  PROMOTED,
  CONTRACT_VERSION,
  MAX_WASM_INPUT_BYTES,
  MAX_WASM_DBT_INPUT_BYTES,
  sha256Hex,
  canonicalSha256Hex,
  slimDbtManifest,
  slimDbtCatalog,
  edgeKey,
  compareEdges,
  instantiateWasmFromSource,
  analyzeDbtBatchedCore,
} from "./core.js";

export {
  PROMOTED,
  CONTRACT_VERSION,
  MAX_WASM_INPUT_BYTES,
  MAX_WASM_DBT_INPUT_BYTES,
  sha256Hex,
  canonicalSha256Hex,
  slimDbtManifest,
  slimDbtCatalog,
  edgeKey,
  compareEdges,
};

/**
 * Instantiate `sqlward_wasm.wasm` from standard WebAssembly sources:
 * `Uint8Array`, `ArrayBuffer`, `WebAssembly.Module`, `Response`, `Promise<Response>`,
 * or `URL` / `string` (via `fetch` + `WebAssembly.instantiateStreaming` with `ArrayBuffer` fallback).
 * Fails closed when `wasmSource` is omitted.
 */
export async function instantiateWasm(wasmSource) {
  return instantiateWasmFromSource(wasmSource);
}

/**
 * Browser / Worker / Edge lossless dbt manifest slimming & batched analysis.
 * Requires either an instantiated `wasm` runtime or a `wasmSource`.
 */
export async function analyzeDbtBatched(request, options = {}) {
  const { wasm, wasmSource, batchSize = 50, maxBatchBytes = 4 * 1_048_576 } = options;
  let cached = wasm || null;
  const getWasm = async () => {
    if (!cached) {
      cached = await instantiateWasm(wasmSource);
    }
    return cached;
  };
  return analyzeDbtBatchedCore(request, {
    batchSize,
    maxBatchBytes,
    execOne: async (payload) => {
      const instance = await getWasm();
      return instance.analyzeDbt(payload, { slim: false });
    },
    getSealWasm: getWasm,
  });
}
