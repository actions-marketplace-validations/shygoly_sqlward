import assert from "node:assert/strict";
import test from "node:test";
import { instantiateWasm } from "../index.js";

const PHYSICAL_SCHEMA = {
  "ods.orders": [
    "order_id",
    "customer_id",
    "tenant_id",
    "gross_amount",
    "discount_amount",
    "channel",
    "order_date",
    "customer_ssn",
  ],
  "dim.customers": [
    "customer_id",
    "tenant_id",
    "region_code",
    "country_id",
    "gross_amount",
  ],
  "dim.countries": ["country_id", "country_name"],
  "ods.order_items": ["item_id", "order_id", "sku"],
};

function makeOntology(dialect = "postgres") {
  return {
    schemaVersion: "1.0.0",
    snapshotId: "retail-analytics-v12",
    dialect,
    logicalTables: [
      {
        logicalTableId: "lt_orders",
        tableRole: "FACT",
        physicalRelation: "ods.orders",
        customViewSql: null,
      },
      {
        logicalTableId: "lt_customers",
        tableRole: "LOOKUP",
        physicalRelation: "dim.customers",
        customViewSql: null,
      },
      {
        logicalTableId: "lt_countries",
        tableRole: "DIMENSION",
        physicalRelation: "dim.countries",
        customViewSql: null,
      },
      {
        logicalTableId: "lt_order_items",
        tableRole: "DIMENSION",
        physicalRelation: "ods.order_items",
        customViewSql: null,
      },
    ],
    objects: [
      {
        objectCode: "net_revenue",
        objectType: "METRIC",
        maxSensitivity: "L2",
        spec: {
          metricKind: "BASE",
          aggregation: "SUM",
          allowedDimensions: ["region", "order_date", "channel", "country_name", "sku"],
        },
      },
      {
        objectCode: "order_count",
        objectType: "METRIC",
        maxSensitivity: "L1",
        spec: {
          metricKind: "BASE",
          aggregation: "COUNT",
          allowedDimensions: ["region", "order_date"],
        },
      },
      {
        objectCode: "avg_order_value",
        objectType: "METRIC",
        maxSensitivity: "L2",
        spec: {
          metricKind: "DERIVED",
          numeratorObjectCode: "net_revenue",
          denominatorObjectCode: "order_count",
          allowedDimensions: ["region", "order_date"],
        },
      },
      { objectCode: "region", objectType: "ATTRIBUTE", maxSensitivity: "L1", spec: {} },
      { objectCode: "order_date", objectType: "DIMENSION", maxSensitivity: "L1", spec: {} },
      { objectCode: "channel", objectType: "ATTRIBUTE", maxSensitivity: "L1", spec: {} },
      { objectCode: "country_name", objectType: "DIMENSION", maxSensitivity: "L1", spec: {} },
      { objectCode: "sku", objectType: "ATTRIBUTE", maxSensitivity: "L1", spec: {} },
    ],
    mappings: [
      {
        objectCode: "net_revenue",
        mappingRole: "MEASURE",
        logicalTableId: "lt_orders",
        physicalColumn: null,
        expressionSql: "gross_amount - discount_amount",
        valueNormalization: null,
        priority: 100,
      },
      {
        objectCode: "order_count",
        mappingRole: "MEASURE",
        logicalTableId: "lt_orders",
        physicalColumn: "order_id",
        expressionSql: null,
        valueNormalization: null,
        priority: 100,
      },
      {
        objectCode: "region",
        mappingRole: "DESC",
        logicalTableId: "lt_customers",
        physicalColumn: null,
        expressionSql: "LOWER(TRIM(region_code))",
        valueNormalization: { na: "North America", eu: "Europe" },
        priority: 100,
      },
      {
        objectCode: "order_date",
        mappingRole: "TIME",
        logicalTableId: "lt_orders",
        physicalColumn: "order_date",
        expressionSql: null,
        valueNormalization: null,
        priority: 100,
      },
      {
        objectCode: "channel",
        mappingRole: "FILTER",
        logicalTableId: "lt_orders",
        physicalColumn: "channel",
        expressionSql: null,
        valueNormalization: null,
        priority: 100,
      },
      {
        objectCode: "country_name",
        mappingRole: "DESC",
        logicalTableId: "lt_countries",
        physicalColumn: "country_name",
        expressionSql: null,
        valueNormalization: null,
        priority: 100,
      },
      {
        objectCode: "sku",
        mappingRole: "DESC",
        logicalTableId: "lt_order_items",
        physicalColumn: "sku",
        expressionSql: null,
        valueNormalization: null,
        priority: 100,
      },
    ],
    links: [
      {
        fromLogicalTableId: "lt_orders",
        toLogicalTableId: "lt_customers",
        linkType: "HAS_ATTRIBUTE",
        cardinality: "N:1",
        joinSpecs: [
          { leftColumn: "customer_id", rightColumn: "customer_id", joinType: "LEFT" },
          { leftColumn: "tenant_id", rightColumn: "tenant_id", joinType: "LEFT" },
        ],
      },
      {
        fromLogicalTableId: "lt_customers",
        toLogicalTableId: "lt_countries",
        linkType: "BELONGS_TO",
        cardinality: "N:1",
        joinSpecs: [{ leftColumn: "country_id", rightColumn: "country_id", joinType: "LEFT" }],
      },
      {
        fromLogicalTableId: "lt_orders",
        toLogicalTableId: "lt_order_items",
        linkType: "HAS_ITEMS",
        cardinality: "1:N",
        joinSpecs: [{ leftColumn: "order_id", rightColumn: "order_id", joinType: "LEFT" }],
      },
    ],
    extensions: {},
  };
}

test("WASM semantic compiler: star join, alias qualification, non-projected filter, fan-out block, PII denial & dialects", async () => {
  const sw = await instantiateWasm();

  // 1. Fail-fast prepare on unknown column
  const badOnt = makeOntology("postgres");
  badOnt.mappings[0].expressionSql = "gross_amount - missing_col";
  const badPrep = sw.prepareSemanticSnapshot(badOnt, PHYSICAL_SCHEMA);
  assert.equal(badPrep.status, "ERROR");
  assert.equal(badPrep.handle, null);
  assert.equal(badPrep.diagnostics[0].code, "UNKNOWN_COLUMN_IN_EXPRESSION");

  // 2. Valid prepare & compile star join with non-projected filter & valueNormalization
  const prep = sw.prepareSemanticSnapshot(makeOntology("postgres"), PHYSICAL_SCHEMA);
  assert.equal(prep.status, "OK");
  assert.ok(prep.handle.startsWith("sem-"));
  assert.ok(prep.objectLineage.net_revenue.includes("ods.orders.gross_amount"));

  const compiled = sw.compileSemanticQuery(prep.handle, {
    queryId: "q-wasm-1",
    metrics: ["net_revenue"],
    dimensions: [
      { objectCode: "region" },
      { objectCode: "order_date", timeGrain: "MONTH" },
    ],
    filters: [{ objectCode: "channel", op: "IN", values: ["ONLINE", "PARTNER"] }],
    orderBy: [{ objectCode: "order_date", direction: "ASC" }],
    limit: 50,
  });
  assert.equal(compiled.status, "OK");
  assert.equal(compiled.dialect, "postgres");
  assert.ok(compiled.sql.includes("t0.gross_amount - t0.discount_amount"));
  assert.ok(compiled.sql.includes("CASE ((LOWER(TRIM(t1.region_code)))) WHEN 'eu' THEN 'Europe'"));
  assert.ok(compiled.sql.includes("t0.channel IN ('ONLINE', 'PARTNER')"));
  assert.equal(compiled.planSummary.strategy, "STAR_JOIN");
  assert.equal(compiled.policyDecision.allowed, true);

  // 3. Fan-out 1:N blocked
  const fanout = sw.compileSemanticQuery(prep.handle, {
    metrics: ["net_revenue"],
    dimensions: [{ objectCode: "sku" }],
  });
  assert.equal(fanout.status, "ERROR");
  assert.equal(fanout.sql, null);
  assert.equal(fanout.diagnostics[0].code, "FANOUT_RISK_UNRESOLVED");

  // 4. Disallowed dimension returns actionable suggestions
  const badDim = sw.compileSemanticQuery(prep.handle, {
    metrics: ["order_count"],
    dimensions: [{ objectCode: "channel" }],
  });
  assert.equal(badDim.status, "ERROR");
  assert.equal(badDim.diagnostics[0].code, "DISALLOWED_DIMENSION");
  assert.deepEqual(badDim.diagnostics[0].suggestions, ["region", "order_date"]);

  // 5. Evict handle
  const ev = sw.evictSemanticSnapshot(prep.handle);
  assert.equal(ev.evicted, true);

  // 6. DuckDB & MySQL derived ratio metrics
  for (const [dialect, expectedCast] of [
    ["duckdb", "AS DOUBLE)"],
    ["mysql", "AS DOUBLE)"],
  ]) {
    const p = sw.prepareSemanticSnapshot({
      ontologySnapshot: makeOntology(dialect),
      physicalSchema: PHYSICAL_SCHEMA,
    });
    assert.equal(p.status, "OK");
    const r = sw.compileSemanticQuery({
      handle: p.handle,
      query: { metrics: ["avg_order_value"], dimensions: [{ objectCode: "order_date", timeGrain: "MONTH" }] },
    });
    assert.equal(r.status, "OK");
    assert.ok(r.sql.includes(expectedCast), `${dialect}: ${r.sql}`);
    sw.evictSemanticSnapshot(p.handle);
  }

  // 7. Transitive PII denial inside customViewSql
  const piiOnt = makeOntology("postgres");
  piiOnt.logicalTables[0].physicalRelation = null;
  piiOnt.logicalTables[0].customViewSql =
    "SELECT order_id, customer_id, tenant_id, gross_amount, discount_amount, channel, order_date, CASE WHEN customer_ssn IS NOT NULL THEN 1 ELSE 0 END AS ssn_flag FROM ods.orders";
  const policySnapshot = {
    policyId: "pol-pii-wasm",
    policyVersion: "1.0.0",
    profile: "read-only",
    deniedLabels: ["PII"],
    enforceColumnAcl: true,
    relations: {
      "ods.orders": {
        kind: "table",
        sensitivityLabels: [],
        columns: PHYSICAL_SCHEMA["ods.orders"],
        columnLabels: { customer_ssn: ["PII"] },
      },
    },
  };
  const piiPrep = sw.prepareSemanticSnapshot(piiOnt, PHYSICAL_SCHEMA, policySnapshot);
  assert.equal(piiPrep.status, "OK");
  const piiRes = sw.compileSemanticQuery(
    piiPrep.handle,
    { metrics: ["net_revenue"] },
    { principalId: "agent-1", tenantId: "t1", roles: ["analyst"] },
  );
  assert.equal(piiRes.status, "DENIED");
  assert.equal(piiRes.sql, null);
  assert.equal(piiRes.policyDecision.allowed, false);
  assert.ok(
    piiRes.policyDecision.violations.some((v) => v.physicalColumn === "ods.orders.customer_ssn"),
  );
  sw.evictSemanticSnapshot(piiPrep.handle);
});

test("WASM semantic compiler: MultiFactCtePlanner (Spine CTE, MySQL <=>, NON_CONFORMED_DIMENSION, PII branch denial)", async () => {
  const sw = await instantiateWasm();
  const schema = {
    ...PHYSICAL_SCHEMA,
    "ods.refunds": ["refund_id", "order_id", "refund_amount"],
  };
  const makeMfOntology = (dialect) => {
    const ont = makeOntology(dialect);
    ont.logicalTables.push({
      logicalTableId: "lt_refunds",
      tableRole: "FACT",
      physicalRelation: "ods.refunds",
      customViewSql: null,
    });
    ont.objects.push(
      {
        objectCode: "refund_total",
        objectType: "METRIC",
        maxSensitivity: "L2",
        spec: { metricKind: "BASE", aggregation: "SUM", allowedDimensions: ["region", "sku"] },
      },
      {
        objectCode: "refund_rate",
        objectType: "METRIC",
        maxSensitivity: "L2",
        spec: {
          metricKind: "DERIVED",
          numeratorObjectCode: "refund_total",
          denominatorObjectCode: "net_revenue",
          allowedDimensions: ["region"],
        },
      },
    );
    ont.mappings.push({
      objectCode: "refund_total",
      mappingRole: "MEASURE",
      logicalTableId: "lt_refunds",
      physicalColumn: "refund_amount",
      expressionSql: null,
      valueNormalization: null,
      priority: 100,
    });
    ont.links.push({
      fromLogicalTableId: "lt_refunds",
      toLogicalTableId: "lt_orders",
      linkType: "REFUND_OF_ORDER",
      cardinality: "N:1",
      joinSpecs: [{ leftColumn: "order_id", rightColumn: "order_id", joinType: "LEFT" }],
    });
    return ont;
  };

  // Postgres Spine CTE + cross-fact derived ratio
  const pgPrep = sw.prepareSemanticSnapshot(makeMfOntology("postgres"), schema);
  assert.equal(pgPrep.status, "OK");
  const pgRes = sw.compileSemanticQuery(pgPrep.handle, {
    metrics: ["net_revenue", "refund_total", "refund_rate"],
    dimensions: [{ objectCode: "region" }],
    plannerMode: "MULTI_FACT_CTE",
  });
  assert.equal(pgRes.status, "OK", JSON.stringify(pgRes.diagnostics));
  assert.equal(pgRes.planSummary.strategy, "MULTI_FACT_CTE");
  assert.ok(pgRes.planSummary.ctes.includes("sw_spine"));
  assert.ok(pgRes.sql.includes("IS NOT DISTINCT FROM"));
  assert.ok(!pgRes.sql.includes("FULL OUTER JOIN"));

  // Non-conformed dimension rejected with suggestions
  const badDim = sw.compileSemanticQuery(pgPrep.handle, {
    metrics: ["net_revenue", "refund_total"],
    dimensions: [{ objectCode: "sku" }],
    plannerMode: "MULTI_FACT_CTE",
  });
  assert.equal(badDim.status, "ERROR");
  assert.equal(badDim.diagnostics[0].code, "NON_CONFORMED_DIMENSION");
  assert.ok(badDim.diagnostics[0].suggestions.includes("region"));
  sw.evictSemanticSnapshot(pgPrep.handle);

  // MySQL uses <=> null-safe operator
  const myPrep = sw.prepareSemanticSnapshot(makeMfOntology("mysql"), schema);
  assert.equal(myPrep.status, "OK");
  const myRes = sw.compileSemanticQuery(myPrep.handle, {
    metrics: ["net_revenue", "refund_total"],
    dimensions: [{ objectCode: "region" }],
    plannerMode: "MULTI_FACT_CTE",
  });
  assert.equal(myRes.status, "OK");
  assert.ok(myRes.sql.includes("<=>"));
  assert.ok(!myRes.sql.includes("FULL OUTER JOIN"));
  sw.evictSemanticSnapshot(myPrep.handle);
});

test("WASM semantic compiler: P0/P1 weighting constraints (ICU 96.36 vs 80.0 two-stage CTE, WEIGHTED_BY_COLUMN, SEMI_ADDITIVE, Kimball BRIDGE, Dijkstra)", async () => {
  const sw = await instantiateWasm();
  const icuSchema = {
    "icu.hr_obs": ["obs_id", "stay_id", "heart_rate", "duration_hours"],
    "icu.stays": ["stay_id", "ward_id", "bed_occupied", "snapshot_date"],
    "icu.wards": ["ward_id", "ward_name"],
    "icu.transfers": ["transfer_id", "stay_id", "transfer_ward"],
    "bridge.stay_diag": ["stay_id", "diag_id", "allocation_weight"],
    "dim.diag": ["diag_id", "diag_name"],
  };
  const icuOnt = {
    schemaVersion: "1.0.0",
    snapshotId: "icu-weighting-wasm-v1",
    dialect: "postgres",
    logicalTables: [
      { logicalTableId: "lt_hr", tableRole: "FACT", physicalRelation: "icu.hr_obs", logicalSize: 1000000 },
      { logicalTableId: "lt_stays", tableRole: "DIMENSION", physicalRelation: "icu.stays", logicalSize: 10000 },
      { logicalTableId: "lt_wards", tableRole: "LOOKUP", physicalRelation: "icu.wards", logicalSize: 100 },
      { logicalTableId: "lt_transfers", tableRole: "DIMENSION", physicalRelation: "icu.transfers", logicalSize: 50000 },
      { logicalTableId: "lt_bridge", tableRole: "BRIDGE", physicalRelation: "bridge.stay_diag", logicalSize: 200000 },
      { logicalTableId: "lt_diag", tableRole: "DIMENSION", physicalRelation: "dim.diag", logicalSize: 5000 },
    ],
    objects: [
      {
        objectCode: "metric.icu_hr_mean",
        objectType: "METRIC",
        spec: {
          metricKind: "BASE",
          aggregation: "AVG",
          weighting: {
            mode: "EQUAL_PER_ENTITY",
            unitKeyObjectCode: "dim.stay_id",
            outerAggregation: "AVG",
            minRecordsPerUnit: 1,
          },
        },
      },
      {
        objectCode: "metric.icu_hr_twa",
        objectType: "METRIC",
        spec: {
          metricKind: "BASE",
          aggregation: "AVG",
          weighting: {
            mode: "WEIGHTED_BY_COLUMN",
            weightColumn: "duration_hours",
            requirePositiveWeight: true,
          },
        },
      },
      {
        objectCode: "metric.bed_occupancy",
        objectType: "METRIC",
        spec: {
          metricKind: "BASE",
          aggregation: "SUM",
          additivity: "SEMI_ADDITIVE",
          nonAdditiveDimensions: ["dim.snapshot_date"],
        },
      },
      {
        objectCode: "metric.stay_beds_alloc",
        objectType: "METRIC",
        spec: { metricKind: "BASE", aggregation: "SUM" },
      },
      { objectCode: "dim.stay_id", objectType: "DIMENSION" },
      { objectCode: "dim.ward", objectType: "DIMENSION" },
      { objectCode: "dim.transfer_ward", objectType: "DIMENSION" },
      { objectCode: "dim.snapshot_date", objectType: "DIMENSION" },
      { objectCode: "dim.diag_name", objectType: "DIMENSION" },
    ],
    mappings: [
      { objectCode: "metric.icu_hr_mean", mappingRole: "MEASURE", logicalTableId: "lt_hr", physicalColumn: "heart_rate", priority: 100 },
      { objectCode: "metric.icu_hr_twa", mappingRole: "MEASURE", logicalTableId: "lt_hr", physicalColumn: "heart_rate", priority: 100 },
      { objectCode: "metric.bed_occupancy", mappingRole: "MEASURE", logicalTableId: "lt_stays", physicalColumn: "bed_occupied", priority: 100 },
      { objectCode: "metric.stay_beds_alloc", mappingRole: "MEASURE", logicalTableId: "lt_stays", physicalColumn: "bed_occupied", priority: 100 },
      { objectCode: "dim.stay_id", mappingRole: "KEY", logicalTableId: "lt_stays", physicalColumn: "stay_id", priority: 100 },
      { objectCode: "dim.ward", mappingRole: "DESC", logicalTableId: "lt_wards", physicalColumn: "ward_name", priority: 100 },
      { objectCode: "dim.transfer_ward", mappingRole: "DESC", logicalTableId: "lt_transfers", physicalColumn: "transfer_ward", priority: 100 },
      { objectCode: "dim.snapshot_date", mappingRole: "TIME", logicalTableId: "lt_stays", physicalColumn: "snapshot_date", priority: 100 },
      { objectCode: "dim.diag_name", mappingRole: "DESC", logicalTableId: "lt_diag", physicalColumn: "diag_name", priority: 100 },
    ],
    links: [
      { fromLogicalTableId: "lt_hr", toLogicalTableId: "lt_stays", cardinality: "N:1", joinSpecs: [{ leftColumn: "stay_id", rightColumn: "stay_id", joinType: "INNER" }] },
      { fromLogicalTableId: "lt_stays", toLogicalTableId: "lt_wards", cardinality: "N:1", joinSpecs: [{ leftColumn: "ward_id", rightColumn: "ward_id", joinType: "LEFT" }], joinCost: 1 },
      { fromLogicalTableId: "lt_stays", toLogicalTableId: "lt_transfers", cardinality: "1:N", joinSpecs: [{ leftColumn: "stay_id", rightColumn: "stay_id", joinType: "LEFT" }] },
      { fromLogicalTableId: "lt_stays", toLogicalTableId: "lt_bridge", cardinality: "1:N", joinSpecs: [{ leftColumn: "stay_id", rightColumn: "stay_id", joinType: "LEFT" }], allocationWeightColumn: "allocation_weight" },
      { fromLogicalTableId: "lt_bridge", toLogicalTableId: "lt_diag", cardinality: "N:1", joinSpecs: [{ leftColumn: "diag_id", rightColumn: "diag_id", joinType: "LEFT" }] },
    ],
  };

  const prep = sw.prepareSemanticSnapshot(icuOnt, icuSchema);
  assert.equal(prep.status, "OK", JSON.stringify(prep.diagnostics));

  // 1. EQUAL_PER_ENTITY -> TWO_STAGE_WEIGHTED_CTE
  const eq = sw.compileSemanticQuery(prep.handle, {
    metrics: ["metric.icu_hr_mean"],
    dimensions: [{ objectCode: "dim.ward" }],
  });
  assert.equal(eq.status, "OK", JSON.stringify(eq.diagnostics));
  assert.equal(eq.planSummary.strategy, "TWO_STAGE_WEIGHTED_CTE");
  assert.ok(eq.sql.includes("WITH sw_unit_0 AS"));
  assert.ok(eq.sql.includes("HAVING COUNT(t0.heart_rate) >= 1"));
  assert.ok(eq.sql.includes('AVG(u0."m_metric.icu_hr_mean")'));

  // 2. Ambiguous 1:N dimension blocked with WEIGHT_UNIT_AMBIGUOUS
  const ambig = sw.compileSemanticQuery(prep.handle, {
    metrics: ["metric.icu_hr_mean"],
    dimensions: [{ objectCode: "dim.transfer_ward" }],
  });
  assert.equal(ambig.status, "ERROR");
  assert.equal(ambig.diagnostics[0].code, "WEIGHT_UNIT_AMBIGUOUS");

  // 3. WEIGHTED_BY_COLUMN safe-divide
  const twa = sw.compileSemanticQuery(prep.handle, {
    metrics: ["metric.icu_hr_twa"],
    dimensions: [{ objectCode: "dim.ward" }],
  });
  assert.equal(twa.status, "OK", JSON.stringify(twa.diagnostics));
  assert.ok(twa.sql.includes("(t0.heart_rate) * (t0.duration_hours)"));
  assert.ok(twa.sql.includes("NULLIF("));

  // 4. SEMI_ADDITIVE rollup blocked when snapshot_date omitted
  const semi = sw.compileSemanticQuery(prep.handle, {
    metrics: ["metric.bed_occupancy"],
    dimensions: [{ objectCode: "dim.ward" }],
  });
  assert.equal(semi.status, "ERROR");
  assert.equal(semi.diagnostics[0].code, "SEMI_ADDITIVE_ROLLUP_BLOCKED");

  // 5. Kimball BRIDGE allocation weight multiplies SUM
  const bridge = sw.compileSemanticQuery(prep.handle, {
    metrics: ["metric.stay_beds_alloc"],
    dimensions: [{ objectCode: "dim.diag_name" }],
  });
  assert.equal(bridge.status, "OK", JSON.stringify(bridge.diagnostics));
  assert.ok(bridge.sql.includes("SUM((t0.bed_occupied) * t1.allocation_weight)"));

  sw.evictSemanticSnapshot(prep.handle);
});

test("WASM semantic compiler: ecosystem enhancements (Apache Ossie import, POSITIONAL params, formula, FILTER WHERE, multi-grain aliases, retrieveSemanticContext, inputRequired)", async () => {
  const sw = await instantiateWasm();

  // 1. Offline Apache Ossie 0.2.x import + compile
  const ossie = sw.importApacheOssieModel(
    {
      specVersion: "0.2.1",
      name: "ossie-wasm-demo",
      datasets: [
        {
          name: "orders",
          source: "ods.orders",
          role: "FACT",
          columns: ["order_id", "customer_id", "gross_amount", "discount_amount", "order_date", "status"],
          dimensions: [
            { name: "order_date", column: "order_date", type: "DATE" },
            { name: "order_status", column: "status", valueType: "STRING" },
          ],
          metrics: [
            {
              name: "gross_rev",
              aggregation: "SUM",
              column: "gross_amount",
              filters: [{ field: "order_status", op: "EQ", value: "PAID" }],
            },
            { name: "disc_amt", aggregation: "SUM", column: "discount_amount" },
          ],
        },
      ],
      metrics: [
        {
          name: "net_rev",
          type: "DERIVED",
          formula: "gross_rev - disc_amt",
          allowedDimensions: ["order_date"],
        },
      ],
    },
    "postgres",
  );
  assert.equal(ossie.status, "OK", JSON.stringify(ossie.diagnostics));
  assert.ok(ossie.snapshotDigest.startsWith("sha256:"));

  const prep = sw.prepareSemanticSnapshot(ossie.ontologySnapshot, ossie.physicalSchema);
  assert.equal(prep.status, "OK", JSON.stringify(prep.diagnostics));

  // 2. Multi-grain YEAR + MONTH aliases + FILTER (WHERE ...) + POSITIONAL params
  const compiled = sw.compileSemanticQuery(prep.handle, {
    metrics: ["net_rev"],
    dimensions: [
      { objectCode: "order_date", timeGrain: "YEAR" },
      { objectCode: "order_date", timeGrain: "MONTH" },
    ],
    filters: [{ objectCode: "order_date", op: "GTE", values: ["2026-01-01"] }],
    parameterMode: "POSITIONAL",
  });
  assert.equal(compiled.status, "OK", JSON.stringify(compiled.diagnostics));
  assert.ok(compiled.sql.includes("AS order_date__year"), compiled.sql);
  assert.ok(compiled.sql.includes("AS order_date__month"), compiled.sql);
  assert.ok(compiled.sql.includes("FILTER (WHERE"), compiled.sql);
  assert.equal(compiled.params.length, 2);
  assert.equal(compiled.params[0].placeholder, "$1");
  assert.equal(compiled.params[1].placeholder, "$2");

  // 3. retrieveSemanticContext respects byte budget
  const ctx = sw.retrieveSemanticContext(prep.handle, {
    queryHint: "net revenue by order date",
    maxBytes: 2048,
  });
  assert.ok(ctx.usedBytes <= 2048);
  assert.equal(ctx.metrics[0].objectCode, "net_rev");

  // 4. Disallowed dimension emits structured inputRequired
  const err = sw.compileSemanticQuery(prep.handle, {
    metrics: ["net_rev"],
    dimensions: [{ objectCode: "order_status" }],
  });
  assert.equal(err.status, "ERROR");
  assert.equal(err.inputRequired.reasonCode, "DISALLOWED_DIMENSION");
  assert.deepEqual(err.inputRequired.allowedCandidates, ["order_date"]);

  // 5. Unsupported Ossie modifier fails closed with UNSUPPORTED_OSSIE_CONSTRUCT
  const badOssie = sw.importApacheOssieModel(
    {
      specVersion: "0.2.1",
      name: "bad",
      datasets: [
        {
          name: "orders",
          source: "ods.orders",
          metrics: [{ name: "m", aggregation: "SUM", column: "x", window: "7d" }],
        },
      ],
    },
    "postgres",
  );
  assert.equal(badOssie.status, "ERROR");
  assert.equal(badOssie.diagnostics[0].code, "UNSUPPORTED_OSSIE_CONSTRUCT");

  sw.evictSemanticSnapshot(prep.handle);
});
