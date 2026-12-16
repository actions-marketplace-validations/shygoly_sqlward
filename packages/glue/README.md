# `@szdatatalk/sqlward-glue`

Bounded Node.js glue layer over the native Rust `sqlward` CLI (`v0.7.0`).

Provides:

- **Strict JSON parsing**: `decodeUtf8Strict`, `parseStrictJson` with byte/depth caps and duplicate-key rejection.
- **Canonical JSON & SHA-256**: `canonicalJson`, `canonicalSha256` for deterministic digests.
- **Bounded native CLI invocation**: `runAnalyzeJson` spawns `sqlward analyze-json` with `shell: false`, empty environment, timeout, and stdin/stdout byte caps.
- **JSON Schema compilation**: `compileSchema` powered by `ajv`.
- **dbt project bundle analysis**: `@szdatatalk/sqlward-glue/dbt` (`analyzeDbtBundle`).

## Install

```bash
npm install @szdatatalk/sqlward-glue
```

Requires Node.js >= 20.

## Quick start

```js
import { canonicalSha256, parseStrictJson, runAnalyzeJson } from "@szdatatalk/sqlward-glue";

const digest = canonicalSha256({ b: 2, a: 1 });
const result = await runAnalyzeJson({
  binary: "/path/to/sqlward",
  request: {
    dialect: "postgres",
    sql: "INSERT INTO dws.out (id) SELECT id FROM ods.src",
  },
});
console.log(digest, result);
```

## License

Apache-2.0
