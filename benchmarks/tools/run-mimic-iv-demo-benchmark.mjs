#!/usr/bin/env node
/**
 * Opt-in MIMIC-IV Demo 2.2 metric review execution benchmark harness.
 *
 * Hard guardrails:
 * - Zero network requests and explicit `executionStatus: "SKIPPED"` when opt-in is unset.
 * - Fail-closed SHA-256 verification before gunzip/SQLite loading or reviewer invocation.
 * - Empty CSV cells normalized to SQL NULL upon SQLite import.
 * - Separate accounting for counterexample detection, equivalent-SQL false positives,
 *   and oracle-only result/connector-layer boundary demonstrations.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import zlib from "node:zlib";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "../..");
const DEFAULT_MANIFEST = path.join(REPO_ROOT, "benchmarks/manifests/mimic-iv-demo-2.2.v1.json");
const DEFAULT_CACHE_DIR = path.join(REPO_ROOT, "benchmarks/.cache/mimic-iv-demo-2.2");

function sha256Buffer(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function sha256File(filePath) {
  return sha256Buffer(fs.readFileSync(filePath));
}

function getRepoSha() {
  try {
    return execFileSync("git", ["rev-parse", "HEAD"], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    return "UNKNOWN";
  }
}

/**
 * Minimal RFC-4180 CSV parser returning rows of string values.
 * Handles quoted values, escaped double-quotes (""), and CRLF/LF newlines.
 */
export function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(field);
      field = "";
    } else if (ch === "\r") {
      if (text[i + 1] === "\n") i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else if (ch === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows.filter((r) => !(r.length === 1 && r[0] === ""));
}

function quoteIdent(name) {
  return `"${String(name).replace(/"/g, '""')}"`;
}

function loadGzipCsvIntoSqlite(db, tableName, gzBuffer) {
  const csvText = zlib.gunzipSync(gzBuffer).toString("utf8");
  const rows = parseCsv(csvText);
  if (rows.length === 0) {
    throw new Error(`EMPTY_CSV: ${tableName} has no header row`);
  }
  const headers = rows[0].map((h) => h.trim());
  const colsDef = headers.map((h) => `${quoteIdent(h)} TEXT`).join(", ");
  db.exec(`CREATE TABLE ${quoteIdent(tableName)} (${colsDef})`);

  const placeholders = headers.map(() => "?").join(", ");
  const insertStmt = db.prepare(
    `INSERT INTO ${quoteIdent(tableName)} (${headers.map(quoteIdent).join(", ")}) VALUES (${placeholders})`,
  );

  db.exec("BEGIN");
  try {
    for (let r = 1; r < rows.length; r++) {
      const vals = headers.map((_, idx) => {
        const raw = rows[r][idx];
        return raw === undefined || raw === "" ? null : raw;
      });
      insertStmt.run(...vals);
    }
    db.exec("COMMIT");
  } catch (err) {
    db.exec("ROLLBACK");
    throw err;
  }
  return { columns: headers, rowCount: rows.length - 1 };
}

function scalarInt(db, sql) {
  const row = db.prepare(sql).get();
  if (!row) return null;
  const val = Object.values(row)[0];
  return val === null || val === undefined ? null : Number(val);
}

async function loadSqlwardRuntime({ sqlwardEntry, wasmPath }) {
  const entryPath =
    sqlwardEntry ||
    process.env.SQLWARD_ENTRY ||
    path.join(REPO_ROOT, "packages/wasm/index.js");
  const mod = await import(pathToFileURL(path.resolve(entryPath)).href);
  const resolvedWasm =
    wasmPath ||
    process.env.SQLWARD_WASM_PATH ||
    (typeof mod.defaultWasmPath === "function" ? mod.defaultWasmPath() : null);
  const wasmSha256 =
    resolvedWasm && fs.existsSync(resolvedWasm) ? sha256File(resolvedWasm) : null;
  const sw = await mod.instantiateWasm(resolvedWasm);
  return { sw, entryPath: path.resolve(entryPath), wasmPath: resolvedWasm, wasmSha256 };
}

async function resolveVerifiedFiles(manifest, cacheDir, { allowDownload }) {
  fs.mkdirSync(cacheDir, { recursive: true });
  const checks = [];
  const buffers = new Map();

  for (const fileSpec of manifest.files) {
    const localPath = path.join(cacheDir, fileSpec.name);
    let source = "cache";
    if (!fs.existsSync(localPath)) {
      if (!allowDownload) {
        return {
          ok: false,
          errorCode: "MISSING_CACHED_FILE",
          message: `Missing cached file ${fileSpec.name} in ${cacheDir} with downloads disabled`,
          checks,
        };
      }
      source = "download";
      const resp = await fetch(fileSpec.url);
      if (!resp.ok) {
        return {
          ok: false,
          errorCode: "DOWNLOAD_FAILED",
          message: `Failed to fetch ${fileSpec.url}: HTTP ${resp.status}`,
          checks,
        };
      }
      const arrBuf = await resp.arrayBuffer();
      const tmpPath = `${localPath}.tmp-${process.pid}`;
      fs.writeFileSync(tmpPath, Buffer.from(arrBuf));
      fs.renameSync(tmpPath, localPath);
    }

    const buf = fs.readFileSync(localPath);
    const observedSha256 = sha256Buffer(buf);
    const matched = observedSha256 === fileSpec.sha256;
    checks.push({
      name: fileSpec.name,
      table: fileSpec.table,
      source,
      expectedSha256: fileSpec.sha256,
      observedSha256,
      matched,
      bytes: buf.byteLength,
    });
    if (!matched) {
      return {
        ok: false,
        errorCode: "DIGEST_MISMATCH",
        message: `SHA-256 mismatch for ${fileSpec.name}: expected ${fileSpec.sha256}, observed ${observedSha256}`,
        checks,
      };
    }
    buffers.set(fileSpec.table, buf);
  }

  return { ok: true, checks, buffers };
}

export async function runMimicBenchmark(options = {}) {
  const manifestPath = path.resolve(options.manifestPath || DEFAULT_MANIFEST);
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const optInEnv = manifest.optInEnv || "SQLWARD_RUN_MIMIC_BENCHMARK";
  const cacheDirEnv = manifest.cacheDirEnv || "SQLWARD_MIMIC_CACHE_DIR";
  const optIn =
    options.optIn === true ||
    (options.optIn !== false && process.env[optInEnv] === "1");
  const cacheDir = path.resolve(
    options.cacheDir || process.env[cacheDirEnv] || DEFAULT_CACHE_DIR,
  );
  const allowDownload = options.allowDownload !== false;

  const entryPath = path.resolve(
    options.sqlwardEntry ||
      process.env.SQLWARD_ENTRY ||
      path.join(REPO_ROOT, "packages/wasm/index.js"),
  );
  const wasmPath =
    options.wasmPath ||
    process.env.SQLWARD_WASM_PATH ||
    path.join(REPO_ROOT, "packages/wasm/wasm/sqlward_wasm.wasm");
  const wasmSha256 = fs.existsSync(wasmPath) ? sha256File(wasmPath) : null;

  const baseReport = {
    schemaVersion: manifest.schemaVersion,
    dataset: manifest.dataset,
    repoSha: getRepoSha(),
    recordedAt: new Date().toISOString(),
    nodeVersion: process.version,
    sqliteEngine: "node:sqlite",
    sqlwardEntry: entryPath,
    wasmPath,
    wasmSha256,
    scopeDisclaimer: manifest.scopeDisclaimer,
  };

  if (!optIn) {
    return {
      ...baseReport,
      executionStatus: "SKIPPED",
      skipReason: `Opt-in environment variable ${optInEnv}=1 (or --opt-in) is not set; zero network requests performed.`,
      datasetHashesVerified: false,
      fileDigestChecks: [],
      counterexampleSummary: null,
      counterexampleResults: [],
      equivalentControlSummary: null,
      equivalentControlResults: [],
      boundaryDemonstrations: [],
    };
  }

  const verified = await resolveVerifiedFiles(manifest, cacheDir, { allowDownload });
  if (!verified.ok) {
    return {
      ...baseReport,
      executionStatus: "FAILED",
      errorCode: verified.errorCode,
      errorMessage: verified.message,
      datasetHashesVerified: false,
      fileDigestChecks: verified.checks,
      counterexampleSummary: null,
      counterexampleResults: [],
      equivalentControlSummary: null,
      equivalentControlResults: [],
      boundaryDemonstrations: [],
    };
  }

  const { DatabaseSync } = await import("node:sqlite");
  const { sw } = await loadSqlwardRuntime({
    sqlwardEntry: entryPath,
    wasmPath,
  });

  const db = new DatabaseSync(":memory:");
  const loadedTables = {};
  try {
    for (const [tableName, buf] of verified.buffers.entries()) {
      loadedTables[tableName] = loadGzipCsvIntoSqlite(db, tableName, buf);
    }

    const counterexampleResults = [];
    for (const pair of manifest.counterexamples) {
      const refVal = scalarInt(db, pair.referenceSql);
      const ceVal = scalarInt(db, pair.counterexampleSql);
      const refReview = sw.reviewQuery({
        catalog: manifest.catalog,
        metricId: pair.metricId,
        dialect: "postgres",
        sql: pair.referenceSql,
      });
      const ceReview = sw.reviewQuery({
        catalog: manifest.catalog,
        metricId: pair.metricId,
        dialect: "postgres",
        sql: pair.counterexampleSql,
      });
      const ceCodes = (ceReview.diagnostics || []).map((d) => d.code);
      const expectedCodes = pair.expectedDiagnosticCodes || [];
      const codesMatched = expectedCodes.every((c) => ceCodes.includes(c));
      const oracleOk =
        refVal === pair.expectedReferenceValue && ceVal === pair.expectedCounterexampleValue;
      const reviewerOk =
        refReview.status === "MATCH" && ceReview.status === "REVIEW" && codesMatched;

      counterexampleResults.push({
        metricId: pair.metricId,
        description: pair.description,
        expectedReferenceValue: pair.expectedReferenceValue,
        observedReferenceValue: refVal,
        expectedCounterexampleValue: pair.expectedCounterexampleValue,
        observedCounterexampleValue: ceVal,
        referenceReviewStatus: refReview.status,
        counterexampleReviewStatus: ceReview.status,
        counterexampleDiagnosticCodes: ceCodes,
        expectedDiagnosticCodes: expectedCodes,
        oracleOk,
        reviewerOk,
        passed: oracleOk && reviewerOk,
      });
    }

    const equivalentControlResults = [];
    for (const ctrl of manifest.equivalentControls || []) {
      const obsVal = scalarInt(db, ctrl.sql);
      const rev = sw.reviewQuery({
        catalog: manifest.catalog,
        metricId: ctrl.metricId,
        dialect: "postgres",
        sql: ctrl.sql,
      });
      const oracleOk = obsVal === ctrl.expectedValue;
      const expectedStatus = ctrl.expectedReviewStatus || "MATCH";
      const statusMatchedExpected = rev.status === expectedStatus;
      equivalentControlResults.push({
        id: ctrl.id,
        metricId: ctrl.metricId,
        description: ctrl.description,
        conservativeBoundary: Boolean(ctrl.conservativeBoundary),
        expectedValue: ctrl.expectedValue,
        observedValue: obsVal,
        reviewStatus: rev.status,
        expectedReviewStatus: expectedStatus,
        diagnosticCodes: (rev.diagnostics || []).map((d) => d.code),
        oracleOk,
        statusMatchedExpected,
        passed: oracleOk && statusMatchedExpected,
      });
    }

    const equivalentControlsTotal = equivalentControlResults.length;
    const equivalentMatched = equivalentControlResults.filter(
      (r) => r.reviewStatus === "MATCH",
    ).length;
    const equivalentUnnecessaryReview = equivalentControlResults.filter(
      (r) => r.reviewStatus !== "MATCH",
    ).length;

    const boundaryDemonstrations = [];
    for (const b of manifest.boundaryDemonstrations || []) {
      if (b.setupSql) {
        db.exec(b.setupSql);
      }
      const refVal = scalarInt(db, b.referenceSql);
      const altSql = b.naiveSql || b.partialSql;
      const altVal = scalarInt(db, altSql);
      const expectedAlt =
        b.expectedNaiveValue !== undefined ? b.expectedNaiveValue : b.expectedPartialValue;
      const oracleOk = refVal === b.expectedReferenceValue && altVal === expectedAlt;
      boundaryDemonstrations.push({
        id: b.id,
        description: b.description,
        staticSqlDetectable: false,
        remediationLayer: b.remediationLayer,
        expectedReferenceValue: b.expectedReferenceValue,
        observedReferenceValue: refVal,
        expectedDivergentValue: expectedAlt,
        observedDivergentValue: altVal,
        oracleOk,
      });
    }

    const allPassed =
      counterexampleResults.every((r) => r.passed) &&
      equivalentControlResults.every((r) => r.passed) &&
      boundaryDemonstrations.every((r) => r.oracleOk);

    return {
      ...baseReport,
      executionStatus: allPassed ? "EXECUTED" : "FAILED",
      datasetHashesVerified: true,
      loadedTables,
      fileDigestChecks: verified.checks,
      counterexampleSummary: {
        total: counterexampleResults.length,
        passed: counterexampleResults.filter((r) => r.passed).length,
      },
      counterexampleResults,
      equivalentControlSummary: {
        equivalentControlsTotal,
        equivalentMatched,
        equivalentUnnecessaryReview,
        allExpectationsMatched: equivalentControlResults.every((r) => r.passed),
      },
      equivalentControlResults,
      boundaryDemonstrations,
    };
  } finally {
    db.close();
  }
}

function parseCliArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--opt-in") opts.optIn = true;
    else if (a === "--no-download") opts.allowDownload = false;
    else if (a === "--manifest") opts.manifestPath = argv[++i];
    else if (a === "--cache-dir") opts.cacheDir = argv[++i];
    else if (a === "--out") opts.outPath = argv[++i];
    else if (a === "--wasm") opts.wasmPath = argv[++i];
    else if (a === "--entry") opts.sqlwardEntry = argv[++i];
  }
  return opts;
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const opts = parseCliArgs(process.argv.slice(2));
  const report = await runMimicBenchmark(opts);
  const text = `${JSON.stringify(report, null, 2)}\n`;
  if (opts.outPath) {
    const resolvedOut = path.resolve(opts.outPath);
    fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
    fs.writeFileSync(resolvedOut, text);
  }
  process.stdout.write(text);
  if (report.executionStatus === "FAILED") {
    process.exit(1);
  }
}
