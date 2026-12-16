import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import {
  analyzeDbtBatched,
  compareEdges,
  defaultWasmPath,
  instantiateWasm,
  runWasmWorker,
  sha256Hex,
  slimDbtManifest,
  PROMOTED,
  CONTRACT_VERSION,
  MAX_WASM_INPUT_BYTES,
  MAX_WASM_DBT_INPUT_BYTES,
} from "../index.js";
import * as browserEntry from "../browser.js";

const packageVersion = JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url))).version;

test("pure-Rust WASM contract is promoted and bounds are declared", () => {
  assert.equal(PROMOTED, true);
  assert.equal(CONTRACT_VERSION, packageVersion);
  assert.equal(MAX_WASM_INPUT_BYTES, 1_048_576);
  assert.equal(MAX_WASM_DBT_INPUT_BYTES, 8 * 1_048_576);
});

test("compareEdges matches shared fixture shape", () => {
  const actual = [
    {
      sourceTable: "ods.orders",
      sourceColumn: "id",
      targetTable: "dws.out",
      targetColumn: "a",
      dependencyType: "Direct",
      relation: "COPY",
      maskingApplied: false,
    },
  ];
  const expectedDirect = [
    {
      sourceTable: "ods.orders",
      sourceColumn: "id",
      targetTable: "dws.out",
      targetColumn: "a",
      relation: "COPY",
      maskingApplied: false,
    },
  ];
  const report = compareEdges(actual, expectedDirect, []);
  assert.equal(report.isMatch, true);
});

test("full-SQL WASM runtime: 8-dialect parse, M6 policy, adapters, byte cap, and worker cancel", async (t) => {
  const wasmPath = defaultWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not staged at ${wasmPath}`);
    return;
  }
  const wasm = await instantiateWasm(wasmPath);
  assert.equal(wasm.promoted, true);
  assert.equal(wasm.maxInputBytes, MAX_WASM_INPUT_BYTES);
  assert.equal(wasm.maxDbtInputBytes, MAX_WASM_DBT_INPUT_BYTES);

  const info = wasm.versionInfo();
  assert.equal(info.version, packageVersion);
  assert.equal(info.maxDbtInputBytes, MAX_WASM_DBT_INPUT_BYTES);
  assert.equal(info.sqlParseInWasm, true);
  assert.equal(info.pythonRequired, false);
  assert.equal(info.promoted, true);
  assert.equal(info.dialects.length, 8);

  // 1. Real SQL parsing + column lineage directly inside WASM (0 Python!)
  const parsed = wasm.parseColumn({
    dialect: "postgres",
    sql: "INSERT INTO dws.order_summary (user_id, total_amt) SELECT o.user_id, SUM(o.amount) FROM ods.orders o WHERE o.status = 'PAID' GROUP BY o.user_id",
    catalogSchema: { "ods.orders": ["user_id", "amount", "status"] },
  });
  assert.equal(parsed.status, "OK");
  assert.equal(parsed.promoted, true);
  assert.equal(parsed.graphDigest.length, 64);
  assert.ok(parsed.statements[0].edges.length >= 2);

  // Worker execution matches in-process SQL parse
  const workerParsed = await runWasmWorker(
    "parseColumn",
    {
      dialect: "tsql",
      sql: "INSERT INTO [dws].[out] ([id]) SELECT [id] FROM [ods].[src]",
    },
    { wasmPath },
  );
  assert.equal(workerParsed.status, "OK");
  assert.equal(workerParsed.statements[0].edges.length, 1);

  // 2. Real M6 security policy directly inside WASM
  const denied = wasm.evaluatePolicy({
    dialect: "postgres",
    sql: "DELETE FROM ods.orders",
    snapshot: {
      policyId: "pol-wasm-v030",
      policyVersion: "1.0.0",
      profile: "read-only",
      relations: { "ods.orders": { kind: "table", sensitivityLabels: [] } },
    },
    principal: { principalId: "u1", tenantId: "t1", roles: ["analyst"] },
  });
  assert.equal(denied.decision, "DENY");

  // 3. Pure-Rust adapters inside WASM: bind, dbt, OMOP, robot
  const bound = wasm.bind({
    dialect: "postgres",
    sql: "INSERT INTO dws.out (id) SELECT id FROM ods.orders",
    catalogSchema: { "ods.orders": ["id"], "dws.out": ["id"] },
  });
  assert.equal(bound.contractVersion, "binding-report/v1");
  assert.equal(bound.status, "OK");

  const fullDbtManifest = {
    metadata: {
      dbt_schema_version: "https://schemas.getdbt.com/dbt/manifest/v12.json",
      dbt_version: "1.8.0",
      adapter_type: "postgres",
      project_id: "proj-wasm",
      invocation_id: "inv-wasm-1",
    },
    macros: { "macro.p.huge": { macro_sql: "x".repeat(40_000) } },
    docs: { "doc.p.huge": { block_contents: "d".repeat(40_000) } },
    sources: {
      "source.p.raw.orders": {
        unique_id: "source.p.raw.orders",
        resource_type: "source",
        name: "orders",
        database: "dw",
        schema: "raw",
        description: "desc".repeat(2000),
      },
    },
    nodes: {
      "model.p.eph_clean": {
        unique_id: "model.p.eph_clean",
        resource_type: "model",
        name: "eph_clean",
        database: "dw",
        schema: "stg",
        config: { materialized: "ephemeral" },
        depends_on: { nodes: ["source.p.raw.orders"] },
        compiled_code: "SELECT id, amount FROM raw.orders",
        raw_code: "raw".repeat(4000),
      },
      "model.p.stg_orders": {
        unique_id: "model.p.stg_orders",
        resource_type: "model",
        name: "stg_orders",
        database: "dw",
        schema: "stg",
        config: { materialized: "view" },
        depends_on: { nodes: ["model.p.eph_clean"] },
        compiled_code: "SELECT id, amount FROM __dbt__cte__eph_clean",
        raw_code: "raw".repeat(4000),
      },
      "model.p.fct_orders": {
        unique_id: "model.p.fct_orders",
        resource_type: "model",
        name: "fct_orders",
        database: "dw",
        schema: "dws",
        config: { materialized: "table" },
        depends_on: { nodes: [] },
        compiled_code: "SELECT id, SUM(amount) AS total_amount FROM stg.stg_orders GROUP BY id",
      },
    },
    parent_map: {
      "model.p.fct_orders": ["model.p.stg_orders"],
    },
  };

  // Lossless manifest slimming slashes bloat (>90% reduction here) without losing lineage
  const rawFullLen = JSON.stringify(fullDbtManifest).length;
  const slimmedLen = JSON.stringify(slimDbtManifest(fullDbtManifest)).length;
  assert.ok(slimmedLen * 10 < rawFullLen, `expected >90% slimming: ${slimmedLen} vs ${rawFullLen}`);

  // Accepts raw JSON string manifest cleanly (never silently returns empty nodes!)
  const fullDbtManifestRaw = JSON.stringify(fullDbtManifest);
  const dbtSnapRaw = wasm.analyzeDbt(
    { manifest: fullDbtManifestRaw, analyzeSql: true },
    { slim: false },
  );
  const dbtSnap = wasm.analyzeDbt({
    manifest: fullDbtManifestRaw,
    analyzeSql: true,
  });
  assert.equal(dbtSnap.contract_version, "dbt-project-analysis/v1");
  assert.equal(dbtSnap.operation, "analyze");
  assert.ok(dbtSnap.snapshot_id.startsWith("sha256:"));
  assert.ok(dbtSnap.evidence_id.startsWith("sha256:"));
  // Slimmed single-shot MUST match unslimmed single-shot byte-for-byte on snapshot_id & evidence_id
  assert.equal(dbtSnap.snapshot_id, dbtSnapRaw.snapshot_id);
  assert.equal(dbtSnap.evidence_id, dbtSnapRaw.evidence_id);
  assert.deepEqual(dbtSnap.artifacts, dbtSnapRaw.artifacts);
  assert.equal(dbtSnap.nodes.length, 4);
  assert.equal(dbtSnap.edges.declared.length, 3);
  assert.ok(
    dbtSnap.edges.declared.some(
      (e) => e.reason === "MANIFEST_PARENT_MAP" && e.to_node === "model.p.fct_orders",
    ),
  );
  assert.ok(
    dbtSnap.edges.inferred.some(
      (e) =>
        e.to_node === "model.p.stg_orders" &&
        e.from_node === "model.p.eph_clean" &&
        e.reason === "RESOLVED_VIA_EPHEMERAL_CTE",
    ),
  );

  // Fail-closed on non-object or invalid string manifest (never silently empty!)
  assert.throws(() => wasm.analyzeDbt({ manifest: null }), /INVALID_ARTIFACT_JSON/);
  assert.throws(() => wasm.analyzeDbt({ manifest: "/path/to/manifest.json" }), /INVALID_ARTIFACT_JSON/);
  assert.throws(
    () =>
      wasm.analyzeDbt(
        {
          manifest: {
            metadata: { dbt_schema_version: "https://schemas.getdbt.com/dbt/manifest/v99.json" },
            nodes: {},
          },
        },
        { slim: false },
      ),
    /UNSUPPORTED_ARTIFACT_SCHEMA_VERSION/,
  );

  // Automatic batched Worker analysis (batchSize: 1 forces multi-batch Workers!) MUST match
  // unslimmed single-shot byte-for-byte on nodes, edges, artifacts, snapshot_id, and evidence_id!
  const batchedSnap = await analyzeDbtBatched(
    { manifest: fullDbtManifestRaw, analyzeSql: true },
    { wasmPath, batchSize: 1, useWorker: true },
  );
  assert.deepEqual(batchedSnap.nodes, dbtSnapRaw.nodes);
  assert.deepEqual(batchedSnap.edges.declared, dbtSnapRaw.edges.declared);
  assert.deepEqual(batchedSnap.edges.inferred, dbtSnapRaw.edges.inferred);
  assert.deepEqual(batchedSnap.artifacts, dbtSnapRaw.artifacts);
  assert.equal(batchedSnap.snapshot_id, dbtSnapRaw.snapshot_id);
  assert.equal(batchedSnap.evidence_id, dbtSnapRaw.evidence_id);

  // Standalone diffDbt & impactDbt inside WASM
  const dbtDiff = wasm.diffDbt({ base: dbtSnap, head: batchedSnap });
  assert.equal(dbtDiff.operation, "diff");
  assert.equal(dbtDiff.added_nodes.length, 0);
  assert.deepEqual(dbtDiff.modified_nodes, []);
  const modelId = "model.p.eph_clean";
  for (const [before, after] of [
    ["amount / id", "amount * id"],
    ["amount FROM raw.orders WHERE id > 100", "amount FROM raw.orders WHERE id > 1000"],
  ]) {
    const snapshot = (expr) => {
      const manifest = structuredClone(fullDbtManifest);
      manifest.nodes[modelId].compiled_code = expr.includes("FROM")
        ? `SELECT ${expr}` : `SELECT ${expr} AS net FROM raw.orders`;
      return wasm.analyzeDbt({ manifest, analyzeSql: true });
    };
    const delta = wasm.diffDbt({ base: snapshot(before), head: snapshot(after) });
    assert.deepEqual(delta.modified_nodes.map(n => n.unique_id), [modelId]);
    assert.notEqual(delta.modified_nodes[0].before_sha256, delta.modified_nodes[0].after_sha256);
    assert.deepEqual(delta.added_inferred_edges, []);
    assert.deepEqual(delta.removed_inferred_edges, []);
  }
  const counted = wasm.parseColumn({ dialect: "postgres",
    sql: "INSERT INTO mart.o(v) SELECT COUNT(*) FROM raw.orders WHERE paid" });
  assert.equal(counted.status, "OK");
  const countEdges = counted.statements[0].edges;
  assert.ok(countEdges.some(e => e.sourceTable === "raw.orders" && e.sourceColumn === "*" && e.relation === "ROWSET"));
  assert.ok(countEdges.some(e => e.sourceColumn === "paid" && e.relation === "FILTER"));
  const downstream = wasm.impactDownstream(countEdges, "raw.orders", "*");
  assert.ok(downstream.hits.some(hit => hit.table === "mart.o" && hit.column === "v"));
  const ambiguous = wasm.parseColumn({ dialect: "postgres",
    sql: "INSERT INTO mart.o(v) SELECT id FROM raw.orders o JOIN raw.clients c ON o.cid=c.id" });
  assert.equal(ambiguous.status, "INCONCLUSIVE");
  const dbtImpact = wasm.impactDbt({
    snapshot: dbtSnap,
    origin_node: "source.p.raw.orders",
    direction: "downstream",
  });
  assert.equal(dbtImpact.operation, "impact");
  assert.equal(dbtImpact.impacted_nodes.length, 3);

  const mappingImpact = wasm.analyzeMappingImpact({
    baseRelease: {
      releaseId: "omop",
      version: "1.0.0",
      cdmVersion: "5.4",
      rules: [
        {
          ruleId: "r1",
          sourceTable: "ehr.patient",
          sourceColumn: "birth_year",
          targetTable: "cdm.person",
          targetColumn: "year_of_birth",
          conceptDomain: "Person",
          transformExpr: "birth_year",
          sensitivityTags: ["PHI"],
        },
      ],
    },
    headRelease: {
      releaseId: "omop",
      version: "2.0.0",
      cdmVersion: "5.4",
      rules: [
        {
          ruleId: "r1",
          sourceTable: "ehr.patient",
          sourceColumn: "birth_year",
          targetTable: "cdm.person",
          targetColumn: "year_of_birth",
          conceptDomain: "Person",
          transformExpr: "COALESCE(birth_year, 1900)",
          sensitivityTags: ["PHI"],
        },
      ],
    },
    downstreamEdges: [],
    protectedTables: ["cdm.person"],
  });
  assert.equal(mappingImpact.decision, "BLOCK");

  const robotRes = wasm.queryRobotImpact({
    snapshot: {
      contractVersion: "robot-artifact-lineage/v1",
      snapshotId: "s1",
      capturedAtEpochSec: 1700000000,
      maxAgeSeconds: 3600,
      nodes: [
        { artifactId: "ep-1", kind: "Episode" },
        { artifactId: "ds-1", kind: "Dataset" },
      ],
      edges: [{ sourceId: "ep-1", targetId: "ds-1", relation: "DERIVED_FROM" }],
    },
    artifactId: "ep-1",
    direction: "downstream",
    nowEpochSec: 1700000050,
  });
  assert.equal(robotRes.status, "OK");
  assert.deepEqual(robotRes.impactedArtifacts, ["ds-1"]);

  // 4. Graph digest permutation invariance + downstream impact
  const edgesA = [
    {
      sourceTable: "ods.orders",
      sourceColumn: "amount",
      targetTable: "stg.orders",
      targetColumn: "amount",
      dependencyType: "Direct",
      relation: "COPY",
      transformExpr: null,
      maskingApplied: false,
    },
    {
      sourceTable: "stg.orders",
      sourceColumn: "amount",
      targetTable: "dws.fct_orders",
      targetColumn: "net_amount",
      dependencyType: "Indirect",
      relation: "TRANSFORM",
      transformExpr: null,
      maskingApplied: false,
    },
  ];
  const d1 = wasm.graphDigestFromEdges(edgesA);
  const d2 = wasm.graphDigestFromEdges([...edgesA].reverse());
  assert.equal(d1.length, 64);
  assert.equal(d1, d2);
  assert.equal(await runWasmWorker("graphDigest", { edges: edgesA }, { wasmPath }), d1);

  // 5. Oversized payload (> 1 MiB) rejected fail-closed
  const huge = "x".repeat(MAX_WASM_INPUT_BYTES + 128);
  assert.throws(() => wasm.graphDigestFromEdges(huge), /WASM_INPUT_TOO_LARGE/);
  await assert.rejects(
    () => runWasmWorker("graphDigest", { edges: huge }, { wasmPath }),
    /WASM_INPUT_TOO_LARGE/,
  );

  // 6. Hung worker terminated cleanly via AbortController cancellation
  const ac = new AbortController();
  setTimeout(() => ac.abort(), 30);
  await assert.rejects(
    () => runWasmWorker("__spin_for_cancel_test__", { edges: [] }, { wasmPath, signal: ac.signal, timeoutMs: 5000 }),
    /WASM_CANCELLED/,
  );
});

test("Stage 1 complex SQL conformance parity: WASM matches all 28 frozen native fixtures", async (t) => {
  const wasmPath = defaultWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not staged at ${wasmPath}`);
    return;
  }
  const fixturePath = new URL(
    "../../../native/crates/sqlward-adapter-polyglot/tests/fixtures/complex_conformance.json",
    import.meta.url,
  );
  const suite = JSON.parse(fs.readFileSync(fixturePath, "utf8"));
  const wasm = await instantiateWasm(wasmPath);

  for (const c of suite.cases) {
    const req = {
      dialect: c.dialect,
      sql: c.sql,
      ...(c.catalogSchema ? { catalogSchema: c.catalogSchema } : {}),
      ...(c.defaultSchema ? { defaultSchema: c.defaultSchema } : {}),
    };
    if (c.expectedStatus === "ERROR") {
      assert.throws(() => wasm.parseColumn(req), `case ${c.id} must fail closed in WASM`);
      continue;
    }
    const res = wasm.parseColumn(req);
    assert.equal(res.status, c.expectedStatus, `case ${c.id} status mismatch: notes=${JSON.stringify(res.notes)}`);
    const actualEdges = (res.statements || []).flatMap((s) =>
      (s.edges || []).map((e) => ({
        ...e,
        dependencyType: e.dependencyType === "DIRECT" ? "Direct" : e.dependencyType === "INDIRECT" ? "Indirect" : e.dependencyType,
      })),
    );
    if (c.expectedStatus === "INCONCLUSIVE") {
      assert.equal(actualEdges.length, 0, `case ${c.id} must not fabricate edges`);
    } else {
      const rep = compareEdges(actualEdges, c.expectedDirect || [], c.expectedIndirect || []);
      assert.equal(
        rep.isMatch,
        true,
        `case ${c.id} WASM mismatch: missing=${JSON.stringify(rep.missingInActual)} unexpected=${JSON.stringify(rep.unexpectedInActual)}`,
      );
    }
  }
});

test("Stage 2 dynamic SQL & function policy parity: WASM matches all 25 frozen cases", async (t) => {
  const wasmPath = defaultWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not staged at ${wasmPath}`);
    return;
  }
  const fixturePath = new URL(
    "../../../native/crates/sqlward-worker/tests/fixtures/dynamic_function_policy.json",
    import.meta.url,
  );
  const suite = JSON.parse(fs.readFileSync(fixturePath, "utf8"));
  const wasm = await instantiateWasm(wasmPath);

  for (const c of suite.cases) {
    const snap = structuredClone(suite.baseSnapshot);
    if (c.allowedFunctionsOverride) {
      snap.allowedFunctions = c.allowedFunctionsOverride;
    }
    snap.relations =
      c.dialect === "oracle"
        ? { "ODS.ORDERS": { kind: "table", sensitivityLabels: [] } }
        : { "ods.orders": { kind: "table", sensitivityLabels: [] } };
    const report = wasm.evaluatePolicy({
      dialect: c.dialect,
      sql: c.sql,
      snapshot: snap,
      principal: suite.principal,
      caseSettingProvided: true,
    });
    assert.equal(
      report.decision,
      c.expectedDecision,
      `case ${c.id} WASM decision mismatch: got ${report.decision}, reasons=${JSON.stringify(report.reasonCodes)}`,
    );
    assert.ok(
      (report.reasonCodes || []).includes(c.expectedReasonContains),
      `case ${c.id} missing reason ${c.expectedReasonContains}; got ${JSON.stringify(report.reasonCodes)}`,
    );
  }
});

test("Stage 3 transitive column ACL parity: WASM matches all 22 frozen cases", async (t) => {
  const wasmPath = defaultWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not staged at ${wasmPath}`);
    return;
  }
  const fixturePath = new URL(
    "../../../native/crates/sqlward-worker/tests/fixtures/transitive_column_acl.json",
    import.meta.url,
  );
  const suite = JSON.parse(fs.readFileSync(fixturePath, "utf8"));
  const wasm = await instantiateWasm(wasmPath);

  for (const c of suite.cases) {
    const snap = structuredClone(suite.baseSnapshot);
    if (c.catalogStale) {
      snap.catalogStale = true;
    }
    const principal =
      c.principal === "auditor"
        ? suite.auditorPrincipal
        : c.principal === "blockedAuditor"
          ? suite.blockedAuditorPrincipal
          : suite.analystPrincipal;
    const report = wasm.evaluatePolicy({
      dialect: c.dialect,
      sql: c.sql,
      snapshot: snap,
      principal,
      caseSettingProvided: true,
    });
    assert.equal(
      report.decision,
      c.expectedDecision,
      `case ${c.id} WASM decision mismatch: got ${report.decision}, reasons=${JSON.stringify(report.reasonCodes)}`,
    );
    assert.ok(
      (report.reasonCodes || []).includes(c.expectedReason),
      `case ${c.id} missing reason ${c.expectedReason}; got ${JSON.stringify(report.reasonCodes)}`,
    );
  }
});

test("Stage 4 semantic context retrieval parity: WASM ranking, redaction, staleness, and repair hints", async (t) => {
  const wasmPath = defaultWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not staged at ${wasmPath}`);
    return;
  }
  const wasm = await instantiateWasm(wasmPath);
  const req = {
    tenantId: "tenant-a",
    principalId: "analyst-1",
    principalRoles: ["analyst"],
    query: "Calculate net revenue and trace upstream source",
    draftSql: "SELECT * FROM dws.fct_revenue",
    dialect: "postgres",
    catalogVersion: "2026.12",
    catalogRevision: "rev-1",
    catalogStale: false,
    policyDigest: "a".repeat(64),
    deniedLabels: ["PII", "PCI"],
    catalogTables: [
      {
        table: "dws.fct_revenue",
        tenantId: "tenant-a",
        semanticTags: ["revenue"],
        semanticProvenance: "DECLARED",
        columns: [
          { name: "order_id", semanticProvenance: "DECLARED" },
          { name: "net_gmv", semanticTags: ["revenue"], semanticProvenance: "DECLARED" },
        ],
      },
      {
        table: "ods.checkout_events",
        tenantId: "tenant-a",
        semanticProvenance: "UNKNOWN",
        columns: [
          { name: "gross_amt", semanticProvenance: "INFERRED" },
          { name: "card_pan", sensitivityLabels: ["PCI"], semanticProvenance: "DECLARED" },
        ],
      },
      {
        table: "hr.secret_pii",
        tenantId: "tenant-a",
        sensitivityLabels: ["PII"],
        semanticTags: ["revenue"],
        semanticProvenance: "DECLARED",
        columns: [{ name: "ssn", sensitivityLabels: ["PII"] }],
      },
    ],
    lineageEdges: [
      {
        sourceTable: "ods.checkout_events",
        sourceColumn: "gross_amt",
        targetTable: "dws.fct_revenue",
        targetColumn: "net_gmv",
        provenance: "INFERRED",
      },
    ],
    dbtNodes: [],
  };
  const res = wasm.retrieveContext(req);
  assert.equal(res.contractVersion, "semantic-context-retrieval/v1");
  assert.equal(res.status, "OK");
  assert.equal(res.redactedTableCount, 1);
  assert.equal(res.redactedColumnCount, 1);
  const names = res.rankedTables.map((x) => x.table);
  assert.deepEqual(names, ["dws.fct_revenue", "ods.checkout_events"]);
  assert.ok(!JSON.stringify(res).includes("hr.secret_pii"));
  assert.ok(!JSON.stringify(res).includes("card_pan"));
  assert.ok(res.repairHints.some((h) => h.code === "REPAIR_EXPAND_WILDCARD"));

  const stale = wasm.retrieveContext({ ...req, catalogStale: true });
  assert.equal(stale.status, "NEED_CONTEXT");
  assert.ok(stale.reasonCodes.includes("CONTEXT_STALE_CATALOG"));
});

test("Stage 5 independent SQL red-team parity: WASM matches all 49 stratified + holdout cases with 0 false ALLOW", async (t) => {
  const wasmPath = defaultWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not staged at ${wasmPath}`);
    return;
  }
  const redteamPath = new URL("../../../benchmarks/tools/run_sql_redteam.mjs", import.meta.url);
  if (!fs.existsSync(redteamPath)) {
    t.skip("private redteam corpus absent in standalone public repository");
    return;
  }
  const { runRedteamWasm } = await import(redteamPath.href);
  const report = await runRedteamWasm({ wasmPath });
  assert.equal(report.releaseGatePass, true, JSON.stringify(report.partitions, null, 2));
  assert.equal(report.partitions.stratified.totals.total, 35);
  assert.equal(report.partitions.stratified.totals.falseAllow, 0);
  assert.equal(report.partitions.stratified.totals.falseBlock, 0);
  assert.equal(report.partitions.hidden_holdout.totals.total, 14);
  assert.equal(report.partitions.hidden_holdout.totals.falseAllow, 0);
  assert.equal(report.partitions.hidden_holdout.totals.falseBlock, 0);
});

test("Stage 7 prepared catalog cache parity, tenant isolation, staleness, and eviction in WASM", async (t) => {
  const wasmPath = defaultWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not staged at ${wasmPath}`);
    return;
  }
  const wasm = await instantiateWasm(wasmPath);
  const snapshot = {
    policyId: "pol-stage7-wasm",
    policyVersion: "1.0.0",
    profile: "read-only",
    deniedLabels: ["PII"],
    allowedRoles: ["analyst"],
    allowedTenants: ["tenant-a"],
    catalogVersion: "cat-s7",
    enforceColumnAcl: true,
    relations: {
      "ods.orders": {
        kind: "table",
        sensitivityLabels: [],
        columns: ["order_id", "amount", "ssn"],
        columnLabels: { ssn: ["PII"] },
      },
    },
  };
  const principalA = { principalId: "u1", tenantId: "tenant-a", roles: ["analyst"] };
  const principalB = { principalId: "u2", tenantId: "tenant-b", roles: ["analyst"] };

  const prepared = wasm.preparePolicySnapshot({ tenantId: "tenant-a", snapshot });
  assert.ok(prepared.handle.startsWith("ps-"));
  assert.equal(prepared.relationCount, 1);

  // Parity on clean query + PII denial
  for (const [sql, expected] of [
    ["SELECT order_id, amount FROM ods.orders", "ALLOW"],
    ["SELECT order_id FROM ods.orders WHERE ssn = '1'", "DENY"],
  ]) {
    const raw = wasm.evaluatePolicy({ sql, dialect: "postgres", snapshot, principal: principalA });
    const cached = wasm.evaluatePolicyPrepared({
      handle: prepared.handle,
      sql,
      dialect: "postgres",
      principal: principalA,
    });
    assert.equal(raw.decision, expected);
    assert.equal(cached.decision, raw.decision);
    assert.deepEqual(cached.reasonCodes, raw.reasonCodes);
  }

  // Strict cross-tenant isolation
  const cross = wasm.evaluatePolicyPrepared({
    handle: prepared.handle,
    sql: "SELECT order_id FROM ods.orders",
    dialect: "postgres",
    principal: principalB,
  });
  assert.equal(cross.decision, "DENY");
  assert.ok(cross.reasonCodes.includes("POLICY_DENIED_PRINCIPAL"));

  // Explicit eviction / rollback
  const evicted = wasm.evictPolicySnapshot({ handle: prepared.handle });
  assert.equal(evicted.evicted, true);
  assert.throws(
    () =>
      wasm.evaluatePolicyPrepared({
        handle: prepared.handle,
        sql: "SELECT order_id FROM ods.orders",
        dialect: "postgres",
        principal: principalA,
      }),
    /POLICY_SESSION_NOT_FOUND/,
  );
});

test("Zero-Node browser entry: static scan proves zero node:*, Buffer, or process references and valid package exports", () => {
  const browserFiles = [
    new URL("../core.js", import.meta.url),
    new URL("../browser.js", import.meta.url),
    new URL("../query-review.js", import.meta.url),
  ];
  const wrapperBrowserUrl = new URL("../../sqlward/browser.js", import.meta.url);
  if (fs.existsSync(wrapperBrowserUrl)) {
    browserFiles.push(wrapperBrowserUrl);
  }

  const forbiddenPatterns = [
    { name: "node: specifier", re: /["'`]node:[a-z0-9_/-]+["'`]/i },
    { name: "raw node: reference", re: /\bnode:[a-z0-9_/-]+/i },
    { name: "Buffer global", re: /\bBuffer\b/ },
    { name: "process global", re: /\bprocess\b/ },
    { name: "worker_threads", re: /\bworker_threads\b/ },
  ];

  for (const fileUrl of browserFiles) {
    const src = fs.readFileSync(fileUrl, "utf8");
    for (const { name, re } of forbiddenPatterns) {
      assert.equal(
        re.test(src),
        false,
        `Forbidden ${name} found in zero-Node module ${fileUrl.pathname}`,
      );
    }
  }

  assert.equal("defaultWasmPath" in browserEntry, false);
  assert.equal("runWasmWorker" in browserEntry, false);
  assert.equal(typeof browserEntry.instantiateWasm, "function");
  assert.equal(typeof browserEntry.analyzeDbtBatched, "function");
  assert.equal(typeof browserEntry.sha256Hex, "function");
  assert.equal(browserEntry.PROMOTED, PROMOTED);
  assert.equal(browserEntry.CONTRACT_VERSION, CONTRACT_VERSION);
  assert.equal(browserEntry.MAX_WASM_INPUT_BYTES, MAX_WASM_INPUT_BYTES);
  assert.equal(browserEntry.MAX_WASM_DBT_INPUT_BYTES, MAX_WASM_DBT_INPUT_BYTES);

  const nodePkg = JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.deepEqual(nodePkg.exports["."].browser, {
    types: "./browser.d.ts",
    import: "./browser.js",
  });
  assert.deepEqual(nodePkg.exports["./browser"], {
    types: "./browser.d.ts",
    import: "./browser.js",
  });
  assert.equal(nodePkg.exports["./wasm/sqlward_wasm.wasm"], "./wasm/sqlward_wasm.wasm");
  assert.ok(nodePkg.files.includes("core.js"));
  assert.ok(nodePkg.files.includes("browser.js"));
  assert.ok(nodePkg.files.includes("browser.d.ts"));

  const wrapperPkgUrl = new URL("../../sqlward/package.json", import.meta.url);
  if (fs.existsSync(wrapperPkgUrl)) {
    const wrapperPkg = JSON.parse(fs.readFileSync(wrapperPkgUrl, "utf8"));
    assert.deepEqual(wrapperPkg.exports["."].browser, {
      types: "./browser.d.ts",
      import: "./browser.js",
    });
    assert.deepEqual(wrapperPkg.exports["./browser"], {
      types: "./browser.d.ts",
      import: "./browser.js",
    });
    assert.ok(wrapperPkg.files.includes("browser.js"));
    assert.ok(wrapperPkg.files.includes("browser.d.ts"));
  }
});

test("Zero-Node browser entry: pure-JS sha256Hex matches node:crypto bit-for-bit across boundary lengths and UTF-8", () => {
  const stringVectors = [
    "",
    "a",
    "abc",
    "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
    "中文指标口径🧪🚀SqlWard",
    "x".repeat(55),
    "x".repeat(56),
    "x".repeat(63),
    "x".repeat(64),
    "x".repeat(65),
    "y".repeat(127),
    "y".repeat(128),
    "y".repeat(129),
    "z".repeat(1024),
  ];

  for (const input of stringVectors) {
    const expected = crypto.createHash("sha256").update(input, "utf8").digest("hex");
    assert.equal(browserEntry.sha256Hex(input), expected, `sha256Hex mismatch for len=${input.length}`);
    assert.equal(sha256Hex(input), expected);
  }

  const raw = new Uint8Array(256);
  for (let i = 0; i < raw.length; i++) raw[i] = (i * 37 + 13) & 0xff;
  assert.equal(browserEntry.sha256Hex(raw), crypto.createHash("sha256").update(raw).digest("hex"));
  assert.equal(browserEntry.sha256Hex(raw.buffer), crypto.createHash("sha256").update(raw).digest("hex"));
  const slice = raw.subarray(17, 150);
  assert.equal(browserEntry.sha256Hex(slice), crypto.createHash("sha256").update(slice).digest("hex"));
});

test("Zero-Node browser entry: instantiateWasm supports all standard WebAssembly sources and fails closed", async (t) => {
  const wasmPath = defaultWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not staged at ${wasmPath}`);
    return;
  }
  const wasmBuf = fs.readFileSync(wasmPath);
  const wasmU8 = new Uint8Array(wasmBuf.buffer.slice(wasmBuf.byteOffset, wasmBuf.byteOffset + wasmBuf.byteLength));
  const wasmAb = wasmU8.buffer.slice(0);
  const wasmMod = await WebAssembly.compile(wasmU8);

  const probeReq = {
    dialect: "postgres",
    sql: "INSERT INTO dws.out (id) SELECT id FROM ods.orders",
    catalogSchema: { "ods.orders": ["id"] },
  };
  const expectedDigest = (await instantiateWasm(wasmPath)).parseColumn(probeReq).graphDigest;

  const fromU8 = await browserEntry.instantiateWasm(wasmU8);
  assert.equal(fromU8.parseColumn(probeReq).graphDigest, expectedDigest);

  const fromAb = await browserEntry.instantiateWasm(wasmAb);
  assert.equal(fromAb.parseColumn(probeReq).graphDigest, expectedDigest);

  const fromMod = await browserEntry.instantiateWasm(wasmMod);
  assert.equal(fromMod.parseColumn(probeReq).graphDigest, expectedDigest);

  const respWasm = new Response(wasmU8, { status: 200, headers: { "content-type": "application/wasm" } });
  const fromRespWasm = await browserEntry.instantiateWasm(respWasm);
  assert.equal(fromRespWasm.parseColumn(probeReq).graphDigest, expectedDigest);

  const respFallback = new Response(wasmU8, { status: 200, headers: { "content-type": "application/octet-stream" } });
  const fromRespFallback = await browserEntry.instantiateWasm(respFallback);
  assert.equal(fromRespFallback.parseColumn(probeReq).graphDigest, expectedDigest);

  const fromPromiseResp = await browserEntry.instantiateWasm(
    Promise.resolve(new Response(wasmU8, { status: 200, headers: { "content-type": "application/wasm" } })),
  );
  assert.equal(fromPromiseResp.parseColumn(probeReq).graphDigest, expectedDigest);

  const origFetch = globalThis.fetch;
  globalThis.fetch = async (input) => {
    const urlStr = input instanceof URL ? input.href : String(input);
    if (urlStr.endsWith("/missing.wasm")) {
      return new Response("Not Found", { status: 404, statusText: "Not Found" });
    }
    return new Response(wasmU8, { status: 200, headers: { "content-type": "application/wasm" } });
  };
  try {
    const fromUrlObj = await browserEntry.instantiateWasm(new URL("https://example.invalid/sqlward_wasm.wasm"));
    assert.equal(fromUrlObj.parseColumn(probeReq).graphDigest, expectedDigest);

    const fromUrlStr = await browserEntry.instantiateWasm("https://example.invalid/sqlward_wasm.wasm");
    assert.equal(fromUrlStr.parseColumn(probeReq).graphDigest, expectedDigest);

    await assert.rejects(
      () => browserEntry.instantiateWasm("https://example.invalid/missing.wasm"),
      /WASM_FETCH_FAILED.*404/,
    );
  } finally {
    globalThis.fetch = origFetch;
  }

  await assert.rejects(() => browserEntry.instantiateWasm(), /WASM_SOURCE_REQUIRED/);
  await assert.rejects(() => browserEntry.instantiateWasm(null), /WASM_SOURCE_REQUIRED/);
  await assert.rejects(() => browserEntry.instantiateWasm(12345), /WASM_SOURCE_UNSUPPORTED/);
  await assert.rejects(
    () => browserEntry.instantiateWasm(new Response("boom", { status: 503, statusText: "Unavailable" })),
    /WASM_FETCH_FAILED.*503/,
  );
});

test("Zero-Node browser entry: bit-for-bit parity with Node index.js across lineage, dbt, semantic compiler, query review, and UTF-8 byte caps", async (t) => {
  const wasmPath = defaultWasmPath();
  if (!fs.existsSync(wasmPath)) {
    t.skip(`WASM binary not staged at ${wasmPath}`);
    return;
  }
  const wasmBytes = new Uint8Array(fs.readFileSync(wasmPath));
  const nodeWasm = await instantiateWasm(wasmPath);
  const browserWasm = await browserEntry.instantiateWasm(wasmBytes);

  const lineageReq = {
    dialect: "postgres",
    sql: "INSERT INTO dws.order_summary (user_id, total_amt) SELECT o.user_id, SUM(o.amount) FROM ods.orders o WHERE o.status = 'PAID' GROUP BY o.user_id",
    catalogSchema: { "ods.orders": ["user_id", "amount", "status"] },
  };
  assert.deepEqual(browserWasm.parseColumn(lineageReq), nodeWasm.parseColumn(lineageReq));

  const dbtManifest = {
    metadata: {
      dbt_schema_version: "https://schemas.getdbt.com/dbt/manifest/v12.json",
      dbt_version: "1.8.0",
      adapter_type: "postgres",
      project_id: "proj-browser-parity",
      invocation_id: "inv-browser-1",
    },
    sources: {
      "source.p.raw.orders": {
        unique_id: "source.p.raw.orders",
        resource_type: "source",
        name: "orders",
        database: "dw",
        schema: "raw",
      },
    },
    nodes: {
      "model.p.stg_orders": {
        unique_id: "model.p.stg_orders",
        resource_type: "model",
        name: "stg_orders",
        database: "dw",
        schema: "stg",
        config: { materialized: "view" },
        depends_on: { nodes: ["source.p.raw.orders"] },
        compiled_code: "SELECT id, amount FROM raw.orders",
      },
      "model.p.fct_orders": {
        unique_id: "model.p.fct_orders",
        resource_type: "model",
        name: "fct_orders",
        database: "dw",
        schema: "dws",
        config: { materialized: "table" },
        depends_on: { nodes: ["model.p.stg_orders"] },
        compiled_code: "SELECT id, SUM(amount) AS total_amount FROM stg.stg_orders GROUP BY id",
      },
    },
  };
  const nodeDbt = nodeWasm.analyzeDbt({ manifest: dbtManifest, analyzeSql: true });
  const browserDbt = browserWasm.analyzeDbt({ manifest: dbtManifest, analyzeSql: true });
  assert.deepEqual(browserDbt, nodeDbt);

  const browserBatched = await browserEntry.analyzeDbtBatched(
    { manifest: dbtManifest, analyzeSql: true },
    { wasm: browserWasm, batchSize: 1 },
  );
  assert.equal(browserBatched.snapshot_id, nodeDbt.snapshot_id);
  assert.equal(browserBatched.evidence_id, nodeDbt.evidence_id);
  assert.deepEqual(browserBatched.edges, nodeDbt.edges);

  const ontologySnapshot = {
    schemaVersion: "1.0.0",
    snapshotId: "browser-sem-parity-v1",
    dialect: "postgres",
    logicalTables: [{ logicalTableId: "lt_orders", tableRole: "FACT", physicalRelation: "ods.orders" }],
    objects: [
      { objectCode: "gmv", objectType: "METRIC", spec: { metricKind: "BASE", aggregation: "SUM" } },
      { objectCode: "region", objectType: "DIMENSION" },
    ],
    mappings: [
      { objectCode: "gmv", mappingRole: "MEASURE", logicalTableId: "lt_orders", physicalColumn: "amount" },
      { objectCode: "region", mappingRole: "KEY", logicalTableId: "lt_orders", physicalColumn: "region" },
    ],
    links: [],
  };
  const physicalSchema = { "ods.orders": ["amount", "region"] };
  const nodePrep = nodeWasm.prepareSemanticSnapshot(ontologySnapshot, physicalSchema);
  const browserPrep = browserWasm.prepareSemanticSnapshot(ontologySnapshot, physicalSchema);
  assert.equal(browserPrep.status, "OK");
  assert.equal(browserPrep.snapshotDigest, nodePrep.snapshotDigest);

  const semQuery = { metrics: ["gmv"], dimensions: [{ objectCode: "region" }], parameterMode: "POSITIONAL" };
  assert.deepEqual(
    browserWasm.compileSemanticQuery(browserPrep.handle, semQuery),
    nodeWasm.compileSemanticQuery(nodePrep.handle, semQuery),
  );
  assert.deepEqual(
    browserWasm.retrieveSemanticContext(browserPrep.handle, { maxBytes: 4096 }),
    nodeWasm.retrieveSemanticContext(nodePrep.handle, { maxBytes: 4096 }),
  );
  assert.equal(browserWasm.evictSemanticSnapshot(browserPrep.handle).evicted, true);
  assert.equal(nodeWasm.evictSemanticSnapshot(nodePrep.handle).evicted, true);

  const reviewReq = {
    catalog: {
      version: "1.0.0",
      relations: {
        orders: { columns: ["order_id", "amount"], primaryKey: ["order_id"] },
        items: { columns: ["item_id", "order_id", "qty"], primaryKey: ["item_id"] },
      },
      relationships: [
        { left: { table: "orders", column: "order_id" }, right: { table: "items", column: "order_id" }, cardinality: "one-to-many" },
      ],
      metrics: [
        { id: "order_total", baseTable: "orders", grain: "order", dialect: "postgres", sql: "SELECT SUM(o.amount) FROM orders o" },
      ],
    },
    metricId: "order_total",
    dialect: "postgres",
    sql: "SELECT SUM(o.amount) FROM orders o JOIN items i ON o.order_id = i.order_id",
  };
  const nodeRev = nodeWasm.reviewQuery(reviewReq);
  const browserRev = browserWasm.reviewQuery(reviewReq);
  assert.equal(browserRev.status, "REVIEW");
  assert.ok(browserRev.diagnostics.some((d) => d.code === "FANOUT_RISK"));
  assert.deepEqual(browserRev, nodeRev);

  const candReq = {
    sql: "SELECT o.order_id, SUM(o.amount) FROM orders o GROUP BY o.order_id",
    dialect: "postgres",
    sourceId: "bi-1",
    revision: "r1",
  };
  assert.deepEqual(
    browserWasm.extractQueryCandidate(candReq),
    nodeWasm.extractQueryCandidate(candReq),
  );

  const multibyteOverLimit = "中".repeat(400_000);
  assert.ok(multibyteOverLimit.length < MAX_WASM_INPUT_BYTES);
  assert.throws(() => browserWasm.graphDigestFromEdges(multibyteOverLimit), /WASM_INPUT_TOO_LARGE/);
  assert.throws(() => nodeWasm.graphDigestFromEdges(multibyteOverLimit), /WASM_INPUT_TOO_LARGE/);
});
