# Reviewing a generated metric query

Supply a versioned, authorized catalog from the application. The example catalog defines paid revenue, paid orders, inpatient visits and unique inpatients. Its keys, cardinalities and metric definitions are illustrative. The host controls metric approval, catalog visibility and database execution policy.

```js
import { readFileSync } from "node:fs";
import { instantiateWasm } from "@szdatatalk/sqlward";
const catalog = JSON.parse(readFileSync("examples/ai-query-review/catalog.json"));
const sw = await instantiateWasm();
const request = { dialect: "postgres", catalog, metricId: "paid_amount" };

// Before generation: get the metric, entity key and a declared path to detail rows.
const context = sw.reviewQuery({ ...request, relatedTables: ["items"] });
const bad = "SELECT SUM(o.paid) FROM orders o JOIN items i ON o.id=i.order_id WHERE o.state='paid'";
const first = sw.reviewQuery({ ...request, sql: bad });
const retry = sw.reviewQuery({ ...request, previousSql: bad, sql: context.approvedSql });
console.log(first.diagnostics, retry.repair);

// Extract a proposal from reviewed, compiled report SQL. The owner can approve it separately.
const candidate = sw.extractQueryCandidate({
  dialect: "postgres", sql: bad, sourceId: "model.shop.old_report", revision: "git-commit"
});
console.log(candidate.joinKeys, candidate.predicate);
```

The MCP tools are `sqlward_review_query` and `sqlward_extract_query_candidate`. Omitting both SQL and metric ID lists approved metrics and their counting units so the agent can ask a clarification question. Relationships are traversed as declared, in either direction. A null path means that the catalog supplies no route. Equal-length alternatives use catalog order. Keys must use the dialect's folded catalog spelling.

A review matches the candidate SELECT to one approved AST in the source dialect and checks catalog bindings. A different AST requests review even when SQL may be equivalent. Nested scopes require review. Simple equality joins receive key/cardinality diagnostics; more complex conditions need confirmation. On a declared one-to-many relationship, aggregating the one-side measure can duplicate it. COUNT(DISTINCT entity_id) can preserve entity grain; SUM(DISTINCT amount) can collapse different entities with equal amounts. The review evaluates the final SQL again on repair. Diagnostic spans, when available, use Unicode character offsets.

A partition advisory means the analyzer could not confirm a simple top-level conjunctive comparison to a literal or parameter. Actual pruning and runtime costs depend on the engine. With `targetDialect`, a matching source metric can use an approved target template. Otherwise the original SQL is reparsed under the target dialect as a portability probe. `TARGET_PARSED` establishes target syntax only. Review target-dialect semantics using its own approved definition (`dialectSql`) and database tests. Use the existing policy API independently before execution.

The test fixture executes synthetic rows using Node's SQLite engine and compares four approved answers to four wrong alternatives. The query-review API itself is offline and never executes SQL.

For the opt-in, hash-pinned PhysioNet MIMIC-IV Demo 2.2 execution benchmark (7 counterexample pairs, separate equivalent-SQL false-positive controls, and static-review boundary demonstrations), see [`benchmarks/README.md`](../../benchmarks/README.md).
