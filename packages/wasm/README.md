# `@szdatatalk/sqlward`

Zero-Python, offline WebAssembly runtime for **SqlWard** (`v0.7.0`).

Deterministic static SQL analysis with zero runtime dependencies and zero SQL execution:

- **8 SQL dialects**: Postgres, MySQL, T-SQL, Oracle, Hive, Spark, Doris, StarRocks.
- **Column-level lineage & impact**: `parseColumn`, `graphDigestFromEdges`, `impactDownstream`, `impactUpstream`.
- **Security policy & replayable evidence**: `preparePolicySnapshot`, `evaluatePolicyPrepared`, `evaluatePolicy`, `verifyReceipt`, `verifyWorkflowEvidence`.
- **Pure-Rust domain adapters**: `bind`, `analyzeDbt`, `analyzeDbtBatched`, `diffDbt`, `impactDbt`, `profileOmop`, `analyzeMappingImpact`, `queryRobotImpact`, `verifyInterop`.
- **Bounded worker execution**: `runWasmWorker` runs analysis in a terminable `node:worker_threads` worker with `AbortSignal`, timeout, and a 1 MiB payload cap.
- **Zero-Node Browser / Edge entry (`@szdatatalk/sqlward/browser`)**: zero `node:*`, `Buffer`, or `process` imports; instantiates directly from `Uint8Array`, `ArrayBuffer`, `WebAssembly.Module`, `Response`, `Promise<Response>`, or `URL` (and auto-resolves via conditional `"browser"` export).
- **Semantic ontology compiler & interop**: `prepareSemanticSnapshot`, `compileSemanticQuery` (with entity weighting, formulas, `POSITIONAL` params, and `BRIDGE` allocation), `importApacheOssieModel`, and byte-budgeted `retrieveSemanticContext`.

## Install

```bash
npm install @szdatatalk/sqlward
```

Requires Node.js >= 20.

## Quick start

```js
import { instantiateWasm, runWasmWorker } from "@szdatatalk/sqlward";

const wasm = await instantiateWasm();

const lineage = wasm.parseColumn({
  dialect: "postgres",
  sql: "INSERT INTO dws.order_summary (user_id, total_amt) SELECT o.user_id, SUM(o.amount) FROM ods.orders o GROUP BY o.user_id",
  catalogSchema: { "ods.orders": ["user_id", "amount"] },
});

console.log(lineage.status, lineage.graphDigest, lineage.statements);

// 1. Startup (trusted control plane): precompile catalog & PII column policy once per tenant
const trustedSnapshot = {
  policyId: "pol-ro-pii",
  policyVersion: "1.0.0",
  profile: "read-only",
  deniedLabels: ["PII", "COMPENSATION"],
  allowedRoles: ["analyst"],
  allowedTenants: ["tenant-a"],
  enforceColumnAcl: true,
  relations: {
    "hr.employees": {
      kind: "table",
      sensitivityLabels: [],
      columns: ["id", "dept", "ssn", "salary"],
      columnLabels: { ssn: ["PII"], salary: ["COMPENSATION"] },
    },
  },
};
const { handle } = wasm.preparePolicySnapshot({ tenantId: "tenant-a", snapshot: trustedSnapshot });

// 2. Per-request (gateway): verify untrusted LLM SQL against JWT principal & precompiled handle
// Catches disguised writable CTEs, locking hints, SELECT * leaks, and cross-CTE WHERE PII probes:
const decision = wasm.evaluatePolicyPrepared({
  handle,
  dialect: "postgres",
  principal: { principalId: "u1", tenantId: "tenant-a", roles: ["analyst"] },
  sql: "WITH c AS (SELECT id, dept, ssn AS ref_key FROM hr.employees) SELECT id, dept FROM c WHERE ref_key LIKE '320%'",
});
console.log(decision.decision, decision.reasonCodes);
// "DENY" ["POLICY_DENIED_SENSITIVITY_LABEL"] (with constant-time HMAC-SHA256 receipt)

// Or run one-shot policy evaluation inside a bounded worker thread with cancellation support
const controller = new AbortController();
const workerResult = await runWasmWorker(
  "evaluatePolicy",
  {
    dialect: "postgres",
    sql: "WITH purged AS (DELETE FROM hr.employees RETURNING id) SELECT count(*) FROM purged",
    snapshot: trustedSnapshot,
    principal: { principalId: "u1", tenantId: "tenant-a", roles: ["analyst"] },
  },
  { timeoutMs: 5000, signal: controller.signal },
);
console.log(workerResult.decision, workerResult.reasonCodes); // "DENY" ["POLICY_DENIED_WRITE_STATEMENT"]
```

## License

Apache-2.0
