use sqlward_worker::{analyze_process_isolated, WorkerLimits};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sqlward"))
}

#[test]
fn process_isolated_analyze_json_roundtrip() {
    let sql = "INSERT INTO dws.t (a) SELECT b FROM ods.s";
    let out = analyze_process_isolated(
        cli_bin().as_path(),
        sql,
        "postgres",
        &WorkerLimits::default(),
    )
    .expect("process isolated");
    assert!(out.promoted);
    assert!(out.edge_count >= 1);
}

#[test]
fn analyze_graph_digest_matches_evidence_digest() {
    let sql = tempfile_sql("INSERT INTO dws.t (a, b) SELECT x, y FROM ods.s");
    let output = Command::new(cli_bin())
        .args([
            "analyze",
            "--dialect",
            "postgres",
            "--sql-file",
            sql.path.to_str().unwrap(),
        ])
        .output()
        .expect("analyze");
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let top = v.get("graphDigest").and_then(|x| x.as_str()).unwrap();
    let ev = v
        .pointer("/evidence/graphDigest")
        .and_then(|x| x.as_str())
        .unwrap();
    assert_eq!(top.len(), 64);
    assert_eq!(top, ev);
}

struct TempSql {
    path: PathBuf,
}

impl Drop for TempSql {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn tempfile_sql(body: &str) -> TempSql {
    let path = std::env::temp_dir().join(format!("sqlward-cli-digest-{}.sql", std::process::id()));
    std::fs::write(&path, body).unwrap();
    TempSql { path }
}

#[test]
fn analyze_json_rejects_bad_json() {
    let mut child = Command::new(cli_bin())
        .arg("analyze-json")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"{not-json")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
}

#[test]
fn mcp_stdio_supports_semantic_tools_input_required_and_strict_protocol_versions() {
    use serde_json::json;

    let mut child = Command::new(cli_bin())
        .arg("mcp-stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let ontology = json!({
        "schemaVersion": "1.0.0",
        "snapshotId": "mcp-sem-v1",
        "dialect": "postgres",
        "logicalTables": [
            { "logicalTableId": "lt_orders", "tableRole": "FACT", "physicalRelation": "ods.orders" },
            { "logicalTableId": "lt_customers", "tableRole": "DIMENSION", "physicalRelation": "dim.customers" }
        ],
        "objects": [
            {
                "objectCode": "net_revenue",
                "objectType": "METRIC",
                "maxSensitivity": "L1",
                "spec": { "metricKind": "BASE", "aggregation": "SUM", "allowedDimensions": ["region"] }
            },
            { "objectCode": "region", "objectType": "DIMENSION", "maxSensitivity": "L1" },
            { "objectCode": "order_date", "objectType": "DIMENSION", "maxSensitivity": "L1", "valueType": "DATE" }
        ],
        "mappings": [
            { "objectCode": "net_revenue", "mappingRole": "MEASURE", "logicalTableId": "lt_orders", "expressionSql": "gross_amount * 0.9", "priority": 100 },
            { "objectCode": "region", "mappingRole": "DESC", "logicalTableId": "lt_customers", "physicalColumn": "region", "priority": 100 },
            { "objectCode": "order_date", "mappingRole": "TIME", "logicalTableId": "lt_orders", "physicalColumn": "order_date", "priority": 100 }
        ],
        "links": [
            {
                "fromLogicalTableId": "lt_orders",
                "toLogicalTableId": "lt_customers",
                "cardinality": "N:1",
                "joinSpecs": [{ "leftColumn": "customer_id", "rightColumn": "customer_id", "joinType": "LEFT" }]
            }
        ]
    });
    let schema = json!({
        "ods.orders": ["order_id", "customer_id", "gross_amount", "order_date"],
        "dim.customers": ["customer_id", "region"]
    });

    let requests = vec![
        // 1. Supported 2026-07-28 initialize
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2026-07-28", "capabilities": {}, "clientInfo": { "name": "test", "version": "1.0" } }
        }),
        // 2. Unsupported protocolVersion on stateless _meta call -> fail closed
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/list",
            "params": { "_meta": { "protocolVersion": "2099-01-01" } }
        }),
        // 3. sqlward_semantic_context within byte budget, omitting raw expressionSql
        json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {
                "_meta": { "protocolVersion": "2026-07-28" },
                "name": "sqlward_semantic_context",
                "arguments": {
                    "ontologySnapshot": ontology,
                    "physicalSchema": schema,
                    "queryHint": "monthly net revenue by region",
                    "maxBytes": 4096
                }
            }
        }),
        // 4. sqlward_compile_semantic_query with disallowed dimension -> inputRequired candidates
        json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {
                "_meta": { "protocolVersion": "2026-07-28" },
                "name": "sqlward_compile_semantic_query",
                "arguments": {
                    "ontologySnapshot": ontology,
                    "physicalSchema": schema,
                    "query": {
                        "metrics": ["net_revenue"],
                        "dimensions": [{ "objectCode": "order_date" }]
                    }
                }
            }
        }),
    ];

    {
        let stdin = child.stdin.as_mut().unwrap();
        for r in &requests {
            writeln!(stdin, "{}", r).unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let lines: Vec<serde_json::Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4);

    // Check 1: negotiated 2026-07-28
    assert_eq!(lines[0]["result"]["protocolVersion"], "2026-07-28");

    // Check 2: unsupported protocolVersion rejected fail-closed
    assert_eq!(lines[1]["error"]["code"], -32602);
    assert_eq!(
        lines[1]["error"]["data"]["code"],
        "UNSUPPORTED_MCP_PROTOCOL_VERSION"
    );

    // Check 3: sqlward_semantic_context respects maxBytes and omits expressionSql
    let ctx_text = lines[2]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(ctx_text.len() <= 4096);
    let ctx: serde_json::Value = serde_json::from_str(ctx_text).unwrap();
    assert_eq!(ctx["metrics"][0]["objectCode"], "net_revenue");
    assert!(ctx["metrics"][0].get("expressionSql").is_none());

    // Check 4: sqlward_compile_semantic_query returns DISALLOWED_DIMENSION + inputRequired
    let comp_text = lines[3]["result"]["content"][0]["text"].as_str().unwrap();
    let comp: serde_json::Value = serde_json::from_str(comp_text).unwrap();
    assert_eq!(comp["status"], "ERROR");
    assert!(comp["sql"].is_null());
    assert_eq!(comp["diagnostics"][0]["code"], "DISALLOWED_DIMENSION");
    assert_eq!(comp["inputRequired"]["reasonCode"], "DISALLOWED_DIMENSION");
    assert_eq!(
        comp["inputRequired"]["allowedCandidates"],
        json!(["region"])
    );
}
