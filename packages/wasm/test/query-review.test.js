import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
const { DatabaseSync } = await import("node:sqlite").catch(() => ({}));
import { instantiateWasm } from "../index.js";

const catalog = JSON.parse(fs.readFileSync(new URL("../../../examples/ai-query-review/catalog.json", import.meta.url)));
const wasm = await instantiateWasm();
const review = (id, sql, extra = {}) => wasm.reviewQuery({ catalog, metricId: id, dialect: "postgres", sql, ...extra });
const codes = r => r.diagnostics.map(d => d.code);

test("four reference metrics and four wrong answers on a small execution oracle", { skip: !DatabaseSync && "node:sqlite unavailable" }, () => {
  const db = new DatabaseSync(":memory:");
  try {
    db.exec(`CREATE TABLE orders(id,paid,state,paid_at); CREATE TABLE items(id,order_id);
      CREATE TABLE visits(id,patient_id,kind,admitted,discharged); CREATE TABLE diagnoses(visit_id,code);
      INSERT INTO orders VALUES(1,100,'paid',1),(2,100,'paid',2),(3,50,'unpaid',3);
      INSERT INTO items VALUES(1,1),(2,1),(3,1),(4,2);
      INSERT INTO visits VALUES(1,10,'inpatient',1,2),(2,10,'inpatient',3,4),(3,11,'outpatient',1,1);`);
    const wrong = [
      ["SELECT SUM(o.paid) FROM orders o JOIN items i ON o.id=i.order_id WHERE o.state='paid'", 400, "FANOUT_RISK"],
      ["SELECT COUNT(DISTINCT id) FROM orders", 3, "PREDICATE_DIFFERS"],
      [catalog.metrics[3].sql, 1, "PROJECTION_DIFFERS"],
      [catalog.metrics[2].sql, 2, "PROJECTION_DIFFERS"],
    ];
    catalog.metrics.forEach((m, i) => {
      const scalar = sql => Object.values(db.prepare(sql).get())[0];
      assert.equal(scalar(m.sql), [200,2,2,1][i]);
      assert.equal(review(m.id, m.sql).status, "MATCH");
      const [bad, value, code] = wrong[i];
      assert.equal(scalar(bad), value);
      assert.ok(codes(review(m.id, bad)).includes(code));
      const repaired = review(m.id, m.sql, {previousSql: bad});
      assert.deepEqual([repaired.repair.before, repaired.repair.after], ["REVIEW","MATCH"]);
      assert.ok(repaired.repair.clearedCodes.includes(code));
    });
    const bad = wrong[0][0].replace("SUM(o.paid)", "SUM(DISTINCT o.paid)");
    assert.equal(Object.values(db.prepare(bad).get())[0], 100);
    assert.ok(codes(review("paid_amount", bad)).includes("DISTINCT_MEASURE"));
  } finally { db.close(); }
});

test("context paths, missing metadata, cross joins, partitions, binding, historical candidates and target SQL", () => {
  const m = catalog.metrics[0];
  const ctx = review(m.id, undefined, {relatedTables:["items","visits"]});
  assert.equal(ctx.paths[0].steps[0].link.cardinality, "one-to-many");
  assert.equal(ctx.paths[1].steps, null);
  assert.equal(review(undefined, undefined).candidateMetrics.length, 4);
  assert.ok(codes(review(undefined, m.sql)).includes("METRIC_REQUIRED"));
  const join = "SELECT SUM(o.paid) FROM orders o JOIN items i ON o.id=i.order_id";
  assert.ok(codes(review(m.id, join, {catalog:{...catalog,relationships:[]}})).includes("JOIN_CARDINALITY_UNKNOWN"));
  assert.ok(codes(review(m.id, "SELECT SUM(id) FROM orders CROSS JOIN items")).includes("UNRESOLVED_COLUMN"));
  assert.ok(codes(review(m.id, "SELECT SUM(id) FROM orders CROSS JOIN items")).includes("CARTESIAN_RISK"));
  assert.ok(codes(review(m.id, m.sql)).includes("PARTITION_FILTER_UNCONFIRMED"));
  assert.ok(!codes(review(m.id, m.sql+" AND paid_at >= 1")).includes("PARTITION_FILTER_UNCONFIRMED"));
  const target = review(m.id, m.sql, {targetDialect:"mysql"});
  assert.equal(target.translationStatus, "TARGET_PARSED");
  assert.ok(target.targetSql);
  const mysql = "SELECT SUM(`paid`) FROM `orders` WHERE state='paid'";
  const dialectCatalog = { ...catalog, metrics: [{ ...m, dialectSql: {mysql} }] };
  const approved = review(m.id, m.sql, {targetDialect:"mysql",catalog:dialectCatalog});
  assert.equal(approved.translationStatus, "APPROVED_TARGET");
  assert.equal(approved.targetSql, mysql);
  const wrongDate = "SELECT COUNT(DISTINCT id) FROM visits WHERE discharged >= 10";
  const dateMetric = { ...catalog.metrics[2], sql: wrongDate.replace("discharged", "admitted") };
  assert.ok(codes(review(dateMetric.id, wrongDate, {catalog:{...catalog,metrics:[dateMetric]}})).includes("PREDICATE_DIFFERS"));
  assert.ok(codes(review(m.id, m.sql+" GROUP BY paid_at")).includes("GROUPING_DIFFERS"));
  assert.equal(review(m.id, "SELECT SUM(paid) FROM orders WHERE EXISTS (SELECT 1 FROM items)").status, "REVIEW");
  const candidate = wasm.extractQueryCandidate({sql:join,dialect:"postgres",sourceId:"model.p.orders",revision:"fixture-1"});
  assert.equal(candidate.status,"CANDIDATE");
  assert.equal(candidate.joinKeys[0].length,2);
  assert.equal(candidate.revision,"fixture-1");
  assert.throws(() => review(m.id, "SELECT 1; SELECT 2"));
});

test("alias and qualifier-only differences do not trigger review (sqlward#7)", () => {
  const cat = { version: "t", relations: { admissions: { columns: ["subject_id", "hadm_id", "flag"] } },
    metrics: [{ id: "patients", baseTable: "admissions", grain: "patients", dialect: "postgres",
      sql: "SELECT COUNT(DISTINCT subject_id) FROM admissions WHERE flag = 1" }] };
  const run = sql => wasm.reviewQuery({ catalog: cat, metricId: "patients", dialect: "postgres", sql });
  for (const sql of [
    "SELECT COUNT(DISTINCT subject_id) FROM admissions WHERE flag = 1",
    "SELECT COUNT(DISTINCT a.subject_id) FROM admissions a WHERE a.flag = 1",
    "SELECT COUNT(DISTINCT admissions.subject_id) FROM admissions WHERE admissions.flag = 1",
    "SELECT COUNT(DISTINCT x.subject_id) FROM admissions AS x WHERE x.flag = 1",
  ]) {
    const r = run(sql);
    assert.equal(r.status, "MATCH", `${sql} -> ${JSON.stringify(r.diagnostics)}`);
  }
  // real differences must still be reported
  assert.ok(codes(run("SELECT COUNT(DISTINCT a.hadm_id) FROM admissions a WHERE a.flag = 1")).includes("PROJECTION_DIFFERS"));
  assert.ok(codes(run("SELECT COUNT(DISTINCT a.subject_id) FROM admissions a WHERE a.flag = 2")).includes("PREDICATE_DIFFERS"));
  assert.ok(codes(run("SELECT COUNT(a.subject_id) FROM admissions a WHERE a.flag = 1")).includes("PROJECTION_DIFFERS"));
});

test("alias normalization stays conservative for self-joins", () => {
  const cat = { version: "t", relations: { t: { columns: ["id", "parent"] } },
    metrics: [{ id: "m", baseTable: "t", grain: "rows", dialect: "postgres", sql: "SELECT COUNT(*) FROM t" }] };
  const r = wasm.reviewQuery({ catalog: cat, metricId: "m", dialect: "postgres",
    sql: "SELECT COUNT(*) FROM t a JOIN t b ON a.id = b.parent" });
  assert.equal(r.status, "REVIEW");
});
