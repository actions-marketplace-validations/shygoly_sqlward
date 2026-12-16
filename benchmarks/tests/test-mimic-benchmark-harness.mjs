import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { runMimicBenchmark } from "../tools/run-mimic-iv-demo-benchmark.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const RUNNER = path.resolve(__dirname, "../tools/run-mimic-iv-demo-benchmark.mjs");

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("default offline invocation reports SKIPPED with zero network access", async () => {
  const origFetch = globalThis.fetch;
  let fetchCalled = false;
  globalThis.fetch = async () => {
    fetchCalled = true;
    throw new Error("Network access forbidden when opt-in is unset");
  };
  try {
    const report = await runMimicBenchmark({ optIn: false });
    assert.equal(fetchCalled, false);
    assert.equal(report.executionStatus, "SKIPPED");
    assert.equal(report.datasetHashesVerified, false);
    assert.ok(report.scopeDisclaimer.includes("do not estimate general accuracy"));
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("digest mismatch fails closed with non-zero exit before SQLite loading", () => {
  const dir = makeTempDir("sqlward-mimic-mismatch-");
  try {
    const badGz = zlib.gzipSync(Buffer.from("col1,col2\n1,2\n"));
    fs.writeFileSync(path.join(dir, "admissions.csv.gz"), badGz);
    fs.writeFileSync(path.join(dir, "diagnoses_icd.csv.gz"), badGz);
    fs.writeFileSync(path.join(dir, "transfers.csv.gz"), badGz);

    let failed = false;
    let stdout = "";
    try {
      execFileSync(
        process.execPath,
        [RUNNER, "--opt-in", "--no-download", "--cache-dir", dir],
        { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
      );
    } catch (err) {
      failed = true;
      assert.notEqual(err.status, 0);
      stdout = String(err.stdout || "");
    }
    assert.equal(failed, true, "Runner must exit non-zero on SHA-256 mismatch");
    const parsed = JSON.parse(stdout);
    assert.equal(parsed.executionStatus, "FAILED");
    assert.equal(parsed.errorCode, "DIGEST_MISMATCH");
    assert.equal(parsed.datasetHashesVerified, false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("synthetic non-clinical micro-fixture runs end-to-end offline with empty-to-NULL, fanout, controls, and boundaries", async () => {
  const dir = makeTempDir("sqlward-mimic-synth-");
  try {
    const accountsGz = zlib.gzipSync(
      Buffer.from(
        [
          "acct_id,order_id,status,closed_at",
          "1,101,closed,2026-01-10",
          "1,102,open,",
          "2,103,closed,2026-02-05",
        ].join("\n") + "\n",
      ),
    );
    const itemsGz = zlib.gzipSync(
      Buffer.from(
        [
          "order_id,line_num,sku",
          "101,1,A",
          "101,2,B",
          "102,1,A",
          "103,1,C",
        ].join("\n") + "\n",
      ),
    );
    const eventsGz = zlib.gzipSync(
      Buffer.from(
        [
          "acct_id,order_id,zone",
          "1,101,Z1",
          "1,101,Z2",
          "1,,Z2",
          "2,103,Z1",
        ].join("\n") + "\n",
      ),
    );

    fs.writeFileSync(path.join(dir, "accounts.csv.gz"), accountsGz);
    fs.writeFileSync(path.join(dir, "items.csv.gz"), itemsGz);
    fs.writeFileSync(path.join(dir, "events.csv.gz"), eventsGz);

    const manifest = {
      schemaVersion: "mimic-metric-benchmark/v1",
      dataset: "synthetic-non-clinical-micro-fixture",
      optInEnv: "SQLWARD_RUN_MIMIC_BENCHMARK",
      cacheDirEnv: "SQLWARD_MIMIC_CACHE_DIR",
      scopeDisclaimer:
        "Synthetic unit-test fixture; targeted metric-selected checks do not estimate general accuracy.",
      files: [
        {
          name: "accounts.csv.gz",
          table: "accounts",
          url: "https://example.invalid/accounts.csv.gz",
          sha256: sha256(accountsGz),
        },
        {
          name: "items.csv.gz",
          table: "items",
          url: "https://example.invalid/items.csv.gz",
          sha256: sha256(itemsGz),
        },
        {
          name: "events.csv.gz",
          table: "events",
          url: "https://example.invalid/events.csv.gz",
          sha256: sha256(eventsGz),
        },
      ],
      catalog: {
        version: "synth-v1",
        relations: {
          accounts: { columns: ["acct_id", "order_id", "status", "closed_at"], primaryKey: ["order_id"] },
          items: { columns: ["order_id", "line_num", "sku"] },
          events: { columns: ["acct_id", "order_id", "zone"] },
        },
        relationships: [
          {
            left: { table: "accounts", column: "order_id" },
            right: { table: "items", column: "order_id" },
            cardinality: "one-to-many",
          },
        ],
        metrics: [
          {
            id: "unique_accounts",
            baseTable: "accounts",
            grain: "distinct account",
            dialect: "postgres",
            sql: "SELECT COUNT(DISTINCT acct_id) FROM accounts",
          },
          {
            id: "orders_with_items",
            baseTable: "accounts",
            grain: "distinct order",
            dialect: "postgres",
            sql: "SELECT COUNT(DISTINCT a.order_id) FROM accounts a JOIN items i ON a.order_id = i.order_id",
          },
          {
            id: "open_orders_null_closed",
            baseTable: "accounts",
            grain: "distinct open order",
            dialect: "postgres",
            sql: "SELECT COUNT(DISTINCT order_id) FROM accounts WHERE closed_at IS NULL",
          },
        ],
      },
      counterexamples: [
        {
          metricId: "unique_accounts",
          description: "order_id used instead of acct_id",
          referenceSql: "SELECT COUNT(DISTINCT acct_id) FROM accounts",
          expectedReferenceValue: 2,
          counterexampleSql: "SELECT COUNT(DISTINCT order_id) FROM accounts",
          expectedCounterexampleValue: 3,
          expectedDiagnosticCodes: ["PROJECTION_DIFFERS"],
        },
        {
          metricId: "orders_with_items",
          description: "1:N fan-out count",
          referenceSql: "SELECT COUNT(DISTINCT a.order_id) FROM accounts a JOIN items i ON a.order_id = i.order_id",
          expectedReferenceValue: 3,
          counterexampleSql: "SELECT COUNT(*) FROM accounts a JOIN items i ON a.order_id = i.order_id",
          expectedCounterexampleValue: 4,
          expectedDiagnosticCodes: ["FANOUT_RISK"],
        },
        {
          metricId: "open_orders_null_closed",
          description: "Verifies CSV empty cell normalized to SQL NULL",
          referenceSql: "SELECT COUNT(DISTINCT order_id) FROM accounts WHERE closed_at IS NULL",
          expectedReferenceValue: 1,
          counterexampleSql: "SELECT COUNT(DISTINCT order_id) FROM accounts WHERE closed_at IS NOT NULL",
          expectedCounterexampleValue: 2,
          expectedDiagnosticCodes: ["PREDICATE_DIFFERS"],
        },
      ],
      equivalentControls: [
        {
          id: "unique_accounts_alias",
          metricId: "unique_accounts",
          description: "Table alias equivalent",
          sql: "SELECT COUNT(DISTINCT a.acct_id) FROM accounts a",
          expectedValue: 2,
          expectedReviewStatus: "MATCH",
        },
        {
          id: "unique_accounts_cte",
          metricId: "unique_accounts",
          description: "Conservative CTE wrapper",
          sql: "WITH c AS (SELECT acct_id FROM accounts) SELECT COUNT(DISTINCT acct_id) FROM c",
          expectedValue: 2,
          expectedReviewStatus: "REVIEW",
          conservativeBoundary: true,
        },
      ],
      boundaryDemonstrations: [
        {
          id: "non_additive_zone_sum",
          description: "Per-zone distinct sum exceeds union distinct",
          staticSqlDetectable: false,
          remediationLayer: "result-layer",
          naiveSql: "SELECT SUM(cnt) FROM (SELECT zone, COUNT(DISTINCT acct_id) AS cnt FROM events GROUP BY zone)",
          expectedNaiveValue: 3,
          referenceSql: "SELECT COUNT(DISTINCT acct_id) FROM events",
          expectedReferenceValue: 2,
        },
      ],
    };

    const manifestPath = path.join(dir, "manifest.json");
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));

    const report = await runMimicBenchmark({
      optIn: true,
      allowDownload: false,
      manifestPath,
      cacheDir: dir,
    });
    assert.equal(report.executionStatus, "EXECUTED", JSON.stringify(report, null, 2));
    assert.equal(report.datasetHashesVerified, true);
    assert.equal(report.counterexampleSummary.passed, 3);
    assert.equal(report.equivalentControlSummary.equivalentControlsTotal, 2);
    assert.equal(report.equivalentControlSummary.equivalentMatched, 1);
    assert.equal(report.equivalentControlSummary.equivalentUnnecessaryReview, 1);
    assert.equal(report.boundaryDemonstrations[0].staticSqlDetectable, false);
    assert.equal(report.boundaryDemonstrations[0].oracleOk, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
