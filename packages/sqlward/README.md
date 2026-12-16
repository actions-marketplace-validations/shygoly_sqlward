# `sqlward`

Offline, zero-Python WebAssembly runtime for **SqlWard** (`v0.7.0`).

This package is the unscoped convenience entry point that re-exports [`@szdatatalk/sqlward`](https://www.npmjs.com/package/@szdatatalk/sqlward).

## Install

```bash
npm install sqlward
```

Requires Node.js >= 20.

## Quick start

```js
import { instantiateWasm, runWasmWorker } from "sqlward";

const wasm = await instantiateWasm();
const result = wasm.parseColumn({
  dialect: "postgres",
  sql: "INSERT INTO dws.out (id) SELECT id FROM ods.orders",
  catalogSchema: { "ods.orders": ["id"] },
});
console.log(result.status, result.graphDigest);
```

### Browser / Web Worker / Edge (Zero-Node)

```js
import { instantiateWasm } from "sqlward/browser";
// or auto-resolved via conditional "browser" export in bundlers (Vite, esbuild, Webpack):
// import { instantiateWasm } from "sqlward";

const wasm = await instantiateWasm(fetch("/sqlward_wasm.wasm"));
console.log(wasm.versionInfo());
```

## Related packages

- [`@szdatatalk/sqlward`](https://www.npmjs.com/package/@szdatatalk/sqlward) — core zero-Python WASM runtime
- [`@szdatatalk/sqlward-glue`](https://www.npmjs.com/package/@szdatatalk/sqlward-glue) — Node.js glue over the native Rust `sqlward` CLI
- [`@szdatatalk/sqlward-sdk`](https://www.npmjs.com/package/@szdatatalk/sqlward-sdk) — typed TypeScript HTTP client for the SqlWard API

## License

Apache-2.0
