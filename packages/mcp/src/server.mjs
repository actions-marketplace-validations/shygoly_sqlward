/**
 * Zero-dependency MCP stdio server wrapping `@szdatatalk/sqlward` (Pure-Rust WASM).
 *
 * Implements JSON-RPC 2.0 over newline-delimited stdio per Model Context Protocol
 * (`2024-11-05` / `2025-03-26`). Never executes SQL and never connects to any database.
 */
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { pathToFileURL } from "node:url";

const SERVER_NAME = "@szdatatalk/sqlward-mcp";
const SERVER_VERSION = "0.6.1";
const SUPPORTED_PROTOCOL_VERSION = "2024-11-05";

const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export const TOOL_SCHEMAS = [
  {
    name: "sqlward_review_query",
    description: "Review AI-generated metric SQL offline, compare a repair, or omit SQL to get metric and join context. Use only caller-authorized catalog metadata.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: { type: "object", required: ["catalog"], properties: {
      catalog: { type: "object", description: "Versioned relations, relationship keys/cardinalities and approved metrics." },
      metricId: { type: "string" }, dialect: { type: "string" }, sql: { type: "string" },
      targetDialect: { type: "string" }, relatedTables: { type: "array", items: { type: "string" } },
      previousSql: { type: "string" }
    } },
  },
  {
    name: "sqlward_extract_query_candidate",
    description: "Extract projections, filters, grouping and join keys from a reviewed report or compiled dbt SELECT for catalog-owner approval.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: { type: "object", required: ["sql", "sourceId", "revision"], properties: {
      sql: { type: "string" }, dialect: { type: "string" }, sourceId: { type: "string" }, revision: { type: "string" }
    } },
  },
  {
    name: "sqlward_parse_column",
    description:
      "Extract deterministic column-level SQL lineage (DIRECT/INDIRECT edges) offline across 8 dialects without executing SQL.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      required: ["sql"],
      properties: {
        dialect: {
          type: "string",
          enum: ["postgres", "mysql", "doris", "starrocks", "oracle", "spark", "hive", "tsql"],
          default: "postgres",
          description: "SQL dialect to parse.",
        },
        sql: { type: "string", description: "SQL statement(s) to analyze offline." },
        defaultSchema: { type: "string", description: "Optional default schema for unqualified table names." },
        catalogSchema: {
          type: "object",
          description: "Optional map of table name -> array of column names for wildcard/SELECT * resolution.",
        },
      },
    },
  },
  {
    name: "sqlward_evaluate_policy",
    description:
      "Evaluate fail-closed M6 SQL security policy (blocks writes, DDL, dynamic SQL, locking hints, disallowed functions, and direct/transitive PII column leaks) offline.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      required: ["sql"],
      properties: {
        dialect: {
          type: "string",
          enum: ["postgres", "mysql", "doris", "starrocks", "oracle", "spark", "hive", "tsql"],
          default: "postgres",
        },
        sql: { type: "string", description: "SQL query to validate before execution." },
        profile: {
          type: "string",
          enum: ["read-only", "analysis"],
          default: "read-only",
          description: "Built-in M6 policy profile when `snapshot` is omitted.",
        },
        snapshot: {
          type: "object",
          description: "Optional custom M6 PolicySnapshot JSON (relations, deniedLabels, enforceColumnAcl, columnGrants).",
        },
        principal: {
          type: "object",
          description: "Optional TrustedPrincipal ({ principalId, tenantId, roles }).",
        },
      },
    },
  },
  {
    name: "sqlward_column_impact",
    description:
      "Traverse upstream provenance or downstream blast-radius impact for a (table, column) origin from SQL offline.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      required: ["sql", "table", "column"],
      properties: {
        dialect: {
          type: "string",
          enum: ["postgres", "mysql", "doris", "starrocks", "oracle", "spark", "hive", "tsql"],
          default: "postgres",
        },
        sql: { type: "string", description: "SQL script to extract column lineage from." },
        table: { type: "string", description: "Origin table name." },
        column: { type: "string", description: "Origin column name." },
        direction: {
          type: "string",
          enum: ["downstream", "upstream"],
          default: "downstream",
        },
      },
    },
  },
  {
    name: "sqlward_dbt_analyze",
    description:
      "Analyze a dbt project offline from manifest.json (+ optional catalog.json / run_results.json) with automatic slimming & batching.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      properties: {
        manifestPath: { type: "string", description: "Local file path to dbt target/manifest.json." },
        catalogPath: { type: "string", description: "Optional local file path to dbt target/catalog.json." },
        runResultsPath: { type: "string", description: "Optional local file path to dbt target/run_results.json." },
        manifest: { description: "Inline dbt manifest JSON object or string (alternative to manifestPath)." },
        catalog: { description: "Optional inline dbt catalog JSON object or string." },
        analyzeSql: { type: "boolean", default: true },
        batchSize: { type: "integer", default: 50, minimum: 1, maximum: 500 },
      },
    },
  },
  {
    name: "sqlward_dbt_diff",
    description: "Compute structural and column-level lineage diff between base and head dbt snapshots.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      required: ["base", "head"],
      properties: {
        base: { type: "object", description: "Base DbtProjectSnapshot returned by sqlward_dbt_analyze." },
        head: { type: "object", description: "Head DbtProjectSnapshot returned by sqlward_dbt_analyze." },
      },
    },
  },
  {
    name: "sqlward_dbt_impact",
    description: "Compute bounded downstream/upstream blast-radius impact from a dbt node on a DbtProjectSnapshot.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      required: ["snapshot", "originNode"],
      properties: {
        snapshot: { type: "object", description: "DbtProjectSnapshot returned by sqlward_dbt_analyze." },
        originNode: { type: "string", description: "dbt unique_id (e.g. model.analytics.stg_orders)." },
        direction: { type: "string", enum: ["downstream", "upstream", "both"], default: "downstream" },
        maxHops: { type: "integer", default: 6, minimum: 1, maximum: 32 },
      },
    },
  },
  {
    name: "sqlward_version_info",
    description: "Inspect SqlWard WASM runtime version, supported SQL dialects, and input byte ceilings.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: { type: "object", properties: {} },
  },
];

async function loadSqlWardModule(customModulePath) {
  if (customModulePath) {
    return import(pathToFileURL(path.resolve(customModulePath)).href);
  }
  return import("@szdatatalk/sqlward");
}

function readFileUtf8Checked(filePath, label) {
  const abs = path.resolve(filePath);
  if (!fs.existsSync(abs)) {
    throw new Error(`${label} not found: ${path.basename(abs)}`);
  }
  return fs.readFileSync(abs, "utf8");
}

export async function createMcpHandler({ sqlwardModule, wasmPath } = {}) {
  const sw = sqlwardModule || (await loadSqlWardModule(process.env.SQLWARD_MODULE_PATH));
  const resolvedWasmPath = wasmPath || process.env.SQLWARD_WASM_PATH || sw.defaultWasmPath();
  const wasm = await sw.instantiateWasm(resolvedWasmPath);

  const toolsAvailable = TOOL_SCHEMAS.filter(tool => {
    if (tool.name === "sqlward_review_query") return typeof wasm.reviewQuery === "function";
    if (tool.name === "sqlward_extract_query_candidate") return typeof wasm.extractQueryCandidate === "function";
    return true;
  });

  async function callTool(name, args = {}) {
    switch (name) {
      case "sqlward_version_info":
        return wasm.versionInfo();

      case "sqlward_parse_column": {
        if (typeof args.sql !== "string" || !args.sql.trim()) {
          throw new Error("`sql` must be a non-empty string");
        }
        return wasm.parseColumn({
          dialect: args.dialect || "postgres",
          sql: args.sql,
          ...(args.defaultSchema ? { defaultSchema: args.defaultSchema } : {}),
          ...(args.catalogSchema ? { catalogSchema: args.catalogSchema } : {}),
        });
      }

      case "sqlward_evaluate_policy": {
        if (typeof args.sql !== "string" || !args.sql.trim()) {
          throw new Error("`sql` must be a non-empty string");
        }
        const snapshot = args.snapshot || {
          policyId: "sqlward-mcp-default-v1",
          policyVersion: "1.0.0",
          profile: args.profile || "read-only",
          relations: {},
        };
        const principal = args.principal || {
          principalId: "mcp-agent",
          tenantId: "default",
          roles: ["developer"],
        };
        return wasm.evaluatePolicy({
          dialect: args.dialect || "postgres",
          sql: args.sql,
          snapshot,
          principal,
        });
      }

      case "sqlward_review_query":
        return wasm.reviewQuery(args);
      case "sqlward_extract_query_candidate":
        return wasm.extractQueryCandidate(args);
      case "sqlward_column_impact": {
        if (typeof args.sql !== "string" || !args.sql.trim()) {
          throw new Error("`sql` must be a non-empty string");
        }
        if (typeof args.table !== "string" || !args.table.trim()) {
          throw new Error("`table` must be a non-empty string");
        }
        if (typeof args.column !== "string" || !args.column.trim()) {
          throw new Error("`column` must be a non-empty string");
        }
        const parsed = wasm.parseColumn({
          dialect: args.dialect || "postgres",
          sql: args.sql,
        });
        const edges = (parsed.statements || []).flatMap((s) => s.edges || []);
        const direction = args.direction === "upstream" ? "upstream" : "downstream";
        const impact =
          direction === "upstream"
            ? wasm.impactUpstream(edges, args.table, args.column)
            : wasm.impactDownstream(edges, args.table, args.column);
        return {
          status: parsed.status,
          direction,
          origin: { table: args.table, column: args.column },
          graphDigest: wasm.graphDigestFromEdges(edges),
          impact,
        };
      }

      case "sqlward_dbt_analyze": {
        const manifest = args.manifestPath
          ? readFileUtf8Checked(args.manifestPath, "manifestPath")
          : args.manifest;
        if (!manifest) {
          throw new Error("Either `manifestPath` or `manifest` is required");
        }
        const catalog = args.catalogPath
          ? readFileUtf8Checked(args.catalogPath, "catalogPath")
          : args.catalog ?? null;
        const runResults = args.runResultsPath
          ? readFileUtf8Checked(args.runResultsPath, "runResultsPath")
          : args.runResults ?? null;

        return sw.analyzeDbtBatched(
          {
            manifest,
            ...(catalog ? { catalog } : {}),
            ...(runResults ? { run_results: runResults } : {}),
            analyze_sql: args.analyzeSql !== false,
          },
          {
            wasmPath: resolvedWasmPath,
            batchSize: Number.isInteger(args.batchSize) ? args.batchSize : 50,
            useWorker: true,
          },
        );
      }

      case "sqlward_dbt_diff": {
        if (!args.base || !args.head) {
          throw new Error("`base` and `head` dbt snapshots are required");
        }
        return wasm.diffDbt({ base: args.base, head: args.head });
      }

      case "sqlward_dbt_impact": {
        if (!args.snapshot || typeof args.originNode !== "string") {
          throw new Error("`snapshot` and `originNode` are required");
        }
        return wasm.impactDbt({
          snapshot: args.snapshot,
          origin_node: args.originNode,
          direction: args.direction || "downstream",
          max_hops: Number.isInteger(args.maxHops) ? args.maxHops : 6,
        });
      }

      default:
        throw new Error(`Unknown tool: ${name}`);
    }
  }

  async function handleMessage(msg) {
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") {
      return {
        jsonrpc: "2.0",
        id: msg?.id ?? null,
        error: { code: -32600, message: "Invalid Request" },
      };
    }

    const { id, method, params } = msg;

    // Notifications (no id) require no response
    if (method === "notifications/initialized" || method === "notifications/cancelled") {
      return null;
    }

    if (method === "initialize") {
      const requestedVersion =
        typeof params?.protocolVersion === "string"
          ? params.protocolVersion
          : SUPPORTED_PROTOCOL_VERSION;
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: requestedVersion,
          capabilities: { tools: { listChanged: false } },
          serverInfo: {
            name: SERVER_NAME,
            version: SERVER_VERSION,
          },
        },
      };
    }

    if (method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }

    if (method === "tools/list") {
      return {
        jsonrpc: "2.0",
        id,
        result: { tools: toolsAvailable },
      };
    }

    if (method === "tools/call") {
      const toolName = params?.name;
      const toolArgs = params?.arguments || {};
      try {
        const result = await callTool(toolName, toolArgs);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
            isError: false,
          },
        };
      } catch (err) {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: String(err?.message || err) }],
            isError: true,
          },
        };
      }
    }

    if (id === undefined) return null;
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    };
  }

  return { handleMessage, callTool };
}

export async function startStdioServer(options = {}) {
  const handler = await createMcpHandler(options);
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      process.stdout.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error" },
        }) + "\n",
      );
      return;
    }
    const resp = await handler.handleMessage(msg);
    if (resp !== null) {
      process.stdout.write(JSON.stringify(resp) + "\n");
    }
  });
}
