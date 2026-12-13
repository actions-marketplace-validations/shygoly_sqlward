# `@szdatatalk/sqlward-sdk`

Dependency-free, typed TypeScript HTTP client for the **SqlWard** column-level SQL lineage API (`v0.6.1`).

- Strict contract validation on all HTTP responses (`200`, `413`, `422`, `429`, `500`) with fail-closed error sanitization.
- Canonical graph normalization via `normalizeParseResponse`.
- Supports `SqlWardClient` (plus `0.x` compatibility aliases `LineageKitClient` and `LineageAgentClient`).

## Install

```bash
npm install @szdatatalk/sqlward-sdk
```

Requires Node.js >= 20.

## Quick start

```ts
import { SqlWardClient, normalizeParseResponse } from "@szdatatalk/sqlward-sdk";

const client = new SqlWardClient({
  baseUrl: "http://127.0.0.1:8000",
  timeoutMs: 5000,
});

const raw = await client.parseColumn({
  dialect: "postgres",
  sql: "INSERT INTO dws.out (id) SELECT id FROM ods.src",
});

const normalized = normalizeParseResponse(raw);
console.log(normalized.status, normalized.statements);
```

## License

Apache-2.0
