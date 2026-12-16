//! Native CLI.
//!
//! Usage:
//!   sqlward version
//!   sqlward analyze --dialect postgres --sql-file path.sql [--process-isolated]
//!   sqlward analyze-json
//!   sqlward serve --bind 127.0.0.1:8787
//!   sqlward mcp-stdio
//!
//! Never prints raw SQL. Pure-Rust zero-Python runtime (v0.3.0 PROMOTED).

use serde_json::{json, Value};
use sqlward_adapter_polyglot::{AnalyzeOptions, ADAPTER_VERSION, UPSTREAM_PIN};
use sqlward_adapters::{
    bind::{build_binding_report, BindingReportRequest},
    context_retrieval::{retrieve_semantic_context, SemanticContextRequest},
    dbt::{
        analyze_dbt_project, diff_dbt_snapshots, impact_dbt_node, DbtDiffRequest, DbtImpactRequest,
        DbtProjectAnalysisRequest, DBT_CONTRACT_VERSION,
    },
    interop::{verify_local_entitlement, EntitlementVerifyRequest},
    omop::{
        analyze_mapping_impact, profile_omop_lineage, MappingImpactRequest, OmopProfileRequest,
    },
    robot::{query_robot_impact, RobotImpactQuery},
};
use sqlward_binding::{identifier_policy, normalize_dialect};
use sqlward_ir::IR_SCHEMA_VERSION;
use sqlward_lineage::{impact_downstream, impact_upstream};
use sqlward_policy::m6_policy::{PolicySnapshot, TrustedPrincipal};
use sqlward_worker::{
    analyze_bounded_with_options, analyze_process_isolated, evaluate_sql_policy_v1_isolated,
    format_parse_column_response, parse_column_contract_isolated, run_child_analyze_request,
    verify_decision_receipt_json, verify_workflow_evidence_json, ChildAnalyzeRequest, WorkerLimits,
    WorkerResult,
};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = env::args().skip(1).collect::<Vec<_>>();
    if args.is_empty() || args[0] == "version" || args[0] == "--version" {
        return cmd_version();
    }
    match args[0].as_str() {
        "analyze" => {
            args.remove(0);
            cmd_analyze(&args)
        }
        "parse-column" => {
            args.remove(0);
            cmd_parse_column(&args)
        }
        "policy-eval" => {
            args.remove(0);
            cmd_policy_eval(&args)
        }
        "receipt-verify" => {
            args.remove(0);
            cmd_receipt_verify(&args)
        }
        "workflow-verify" => {
            args.remove(0);
            cmd_workflow_verify(&args)
        }
        "bind" => {
            args.remove(0);
            cmd_json_adapter::<BindingReportRequest, _, _>(&args, build_binding_report)
        }
        "dbt" => {
            args.remove(0);
            cmd_json_adapter::<DbtProjectAnalysisRequest, _, _>(&args, analyze_dbt_project)
        }
        "dbt-diff" => {
            args.remove(0);
            cmd_json_adapter::<DbtDiffRequest, _, _>(&args, |r| {
                Ok(diff_dbt_snapshots(&r.base, &r.head))
            })
        }
        "dbt-impact" => {
            args.remove(0);
            cmd_json_adapter::<DbtImpactRequest, _, _>(&args, impact_dbt_node)
        }
        "omop-profile" => {
            args.remove(0);
            cmd_json_adapter::<OmopProfileRequest, _, _>(&args, profile_omop_lineage)
        }
        "mapping-impact" => {
            args.remove(0);
            cmd_json_adapter::<MappingImpactRequest, _, _>(&args, analyze_mapping_impact)
        }
        "robot-impact" => {
            args.remove(0);
            cmd_json_adapter::<RobotImpactQuery, _, _>(&args, query_robot_impact)
        }
        "interop-verify" => {
            args.remove(0);
            cmd_json_adapter::<EntitlementVerifyRequest, _, _>(&args, verify_local_entitlement)
        }
        "context-retrieve" => {
            args.remove(0);
            cmd_json_adapter::<SemanticContextRequest, _, _>(&args, retrieve_semantic_context)
        }
        "analyze-json" => cmd_analyze_json(),
        "serve" => {
            args.remove(0);
            cmd_serve(&args)
        }
        "mcp-stdio" => cmd_mcp_stdio(),
        _ => {
            eprintln!(
                "usage: sqlward version | analyze | parse-column | bind | dbt | dbt-diff | dbt-impact | omop-profile | mapping-impact | robot-impact | interop-verify | policy-eval | receipt-verify | workflow-verify | analyze-json | serve --bind <addr> [--max-dbt-body-bytes <n>] | mcp-stdio"
            );
            ExitCode::from(2)
        }
    }
}

fn cmd_version() -> ExitCode {
    println!("sqlward-cli");
    println!("irSchemaVersion={IR_SCHEMA_VERSION}");
    println!("adapterVersion={ADAPTER_VERSION}");
    println!("upstreamPin={UPSTREAM_PIN}");
    println!("pythonRequired=false");
    println!("status=PROMOTED");
    ExitCode::SUCCESS
}

fn cmd_json_adapter<Req, Resp, F>(args: &[String], f: F) -> ExitCode
where
    Req: for<'de> serde::Deserialize<'de>,
    Resp: serde::Serialize,
    F: FnOnce(&Req) -> Result<Resp, String>,
{
    let mut request_file: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--request-file" => {
                i += 1;
                request_file = args.get(i).cloned();
            }
            other => {
                eprintln!("unknown arg: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let raw = match request_file.as_deref() {
        Some("-") | None => {
            let mut s = String::new();
            if let Err(e) = std::io::stdin().read_to_string(&mut s) {
                eprintln!("stdin read error: {e}");
                return ExitCode::from(1);
            }
            s
        }
        Some(path) => match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("read error: {e}");
                return ExitCode::from(1);
            }
        },
    };
    let req: Req = match serde_json::from_str(&raw) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("invalid request json: {e}");
            return ExitCode::from(2);
        }
    };
    match f(&req) {
        Ok(resp) => {
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("adapter error: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_analyze(args: &[String]) -> ExitCode {
    let mut dialect = "postgres".to_string();
    let mut sql_file: Option<String> = None;
    let mut default_schema: Option<String> = None;
    let mut process_isolated = false;
    let mut profile = "private".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dialect" => {
                i += 1;
                dialect = args.get(i).cloned().unwrap_or_default();
            }
            "--sql-file" => {
                i += 1;
                sql_file = args.get(i).cloned();
            }
            "--default-schema" => {
                i += 1;
                default_schema = args.get(i).cloned();
            }
            "--profile" => {
                i += 1;
                profile = args.get(i).cloned().unwrap_or_else(|| "private".into());
            }
            "--process-isolated" => process_isolated = true,
            other => {
                eprintln!("unknown arg: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let Some(path) = sql_file else {
        eprintln!("--sql-file required");
        return ExitCode::from(2);
    };
    let sql = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("read error: {e}");
            return ExitCode::from(1);
        }
    };
    let mut limits = WorkerLimits::for_profile(&profile);
    if profile == "public" {
        process_isolated = true;
        limits.isolate_process = true;
    }
    let result = if process_isolated {
        let helper = match env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("current_exe: {e}");
                return ExitCode::from(1);
            }
        };
        analyze_process_isolated(&helper, &sql, &dialect, &limits)
    } else {
        let opts = AnalyzeOptions {
            catalog: None,
            default_schema: default_schema.as_deref(),
            case_sensitive_relations: None,
        };
        analyze_bounded_with_options(&sql, &dialect, &limits, opts, None)
    };
    match result {
        Ok(out) => {
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("analyze error: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_analyze_json() -> ExitCode {
    let mut buf = Vec::new();
    if let Err(e) = std::io::stdin().read_to_end(&mut buf) {
        eprintln!("stdin read error: {e}");
        return ExitCode::from(1);
    }
    let req: ChildAnalyzeRequest = match serde_json::from_slice(&buf) {
        Ok(r) => r,
        Err(e) => {
            let resp = sqlward_worker::ChildAnalyzeResponse {
                ok: false,
                result: None,
                error: Some(format!("invalid request json: {e}")),
            };
            println!("{}", serde_json::to_string(&resp).unwrap());
            return ExitCode::from(1);
        }
    };
    let resp = run_child_analyze_request(&req);
    println!("{}", serde_json::to_string(&resp).unwrap());
    if resp.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_serve(args: &[String]) -> ExitCode {
    let mut bind = "127.0.0.1:8787".to_string();
    let mut max_dbt_body_bytes: usize = 32 * 1024 * 1024;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                i += 1;
                bind = args.get(i).cloned().unwrap_or(bind);
            }
            "--max-dbt-body-bytes" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) {
                    max_dbt_body_bytes = v;
                } else {
                    eprintln!("invalid --max-dbt-body-bytes");
                    return ExitCode::from(2);
                }
            }
            other => {
                eprintln!("unknown arg: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let listener = match TcpListener::bind(&bind) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind error: {e}");
            return ExitCode::from(1);
        }
    };
    eprintln!(
        "sqlward serve on http://{bind} (PROMOTED v{ADAPTER_VERSION}; POST /v1/parse/column|/v1/dbt/analyze|/v1/dbt/diff|/v1/dbt/impact; GET /v1/dialects|/v1/contract|/health)"
    );
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                if let Err(e) = handle_http(s, max_dbt_body_bytes) {
                    eprintln!("request error: {e}");
                }
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
    ExitCode::SUCCESS
}

fn handle_http(mut stream: TcpStream, max_dbt_body_bytes: usize) -> Result<(), String> {
    let mut raw = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("incomplete headers".to_string());
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() > 64 * 1024 {
            return write_json(
                &mut stream,
                431,
                &json!({"status":"ERROR","code":"HEADER_TOO_LARGE","message":"headers exceed 64 KiB"}).to_string(),
            );
        }
    };
    let header = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut body = raw[(header_end + 4)..].to_vec();
    let request_line = header.lines().next().unwrap_or("");
    let path = request_line.split_whitespace().nth(1).unwrap_or("/");

    let is_dbt_route = request_line.starts_with("POST ")
        && matches!(path, "/v1/dbt/analyze" | "/v1/dbt/diff" | "/v1/dbt/impact");
    let http_limits = WorkerLimits::default();
    let max_body_bytes = if is_dbt_route {
        max_dbt_body_bytes
    } else {
        http_limits.max_http_body_bytes
    };

    let content_length = header.lines().find_map(|l| {
        let l = l.to_ascii_lowercase();
        l.strip_prefix("content-length:")
            .and_then(|v| v.trim().parse::<usize>().ok())
    });
    if let Some(cl) = content_length {
        if cl > max_body_bytes {
            return write_json(
                &mut stream,
                413,
                &json!({
                    "status":"ERROR",
                    "code":"PAYLOAD_TOO_LARGE",
                    "message":"request body exceeds limit"
                })
                .to_string(),
            );
        }
        while body.len() < cl {
            let mut more = vec![0u8; 64 * 1024];
            let m = stream.read(&mut more).map_err(|e| e.to_string())?;
            if m == 0 {
                break;
            }
            body.extend_from_slice(&more[..m]);
            if body.len() > max_body_bytes {
                return write_json(
                    &mut stream,
                    413,
                    &json!({
                        "status":"ERROR",
                        "code":"PAYLOAD_TOO_LARGE",
                        "message":"request body exceeds limit"
                    })
                    .to_string(),
                );
            }
        }
        body.truncate(cl);
    }

    if request_line.starts_with("GET ") && matches!(path, "/health" | "/v1/health") {
        return write_json(
            &mut stream,
            200,
            &json!({
                "ok": true,
                "promoted": true,
                "status": "PROMOTED",
                "pythonRequired": false,
                "upstreamPin": UPSTREAM_PIN,
                "irSchemaVersion": IR_SCHEMA_VERSION
            })
            .to_string(),
        );
    }
    if request_line.starts_with("GET ") && path == "/v1/dialects" {
        return write_json(&mut stream, 200, &dialects_payload().to_string());
    }
    if request_line.starts_with("GET ") && path == "/v1/contract" {
        return write_json(&mut stream, 200, &contract_payload().to_string());
    }

    if is_dbt_route {
        if body.len() > max_body_bytes {
            return write_json(
                &mut stream,
                413,
                &json!({
                    "status":"ERROR",
                    "code":"PAYLOAD_TOO_LARGE",
                    "message":"request body exceeds limit"
                })
                .to_string(),
            );
        }
        let result_json = match path {
            "/v1/dbt/analyze" => serde_json::from_slice::<DbtProjectAnalysisRequest>(&body)
                .map_err(|e| format!("VALIDATION_ERROR: {e}"))
                .and_then(|req| analyze_dbt_project(&req))
                .and_then(|res| serde_json::to_string(&res).map_err(|e| e.to_string())),
            "/v1/dbt/diff" => serde_json::from_slice::<DbtDiffRequest>(&body)
                .map_err(|e| format!("VALIDATION_ERROR: {e}"))
                .and_then(|req| {
                    serde_json::to_string(&diff_dbt_snapshots(&req.base, &req.head))
                        .map_err(|e| e.to_string())
                }),
            "/v1/dbt/impact" => serde_json::from_slice::<DbtImpactRequest>(&body)
                .map_err(|e| format!("VALIDATION_ERROR: {e}"))
                .and_then(|req| impact_dbt_node(&req))
                .and_then(|res| serde_json::to_string(&res).map_err(|e| e.to_string())),
            _ => unreachable!(),
        };
        return match result_json {
            Ok(out) => write_json(&mut stream, 200, &out),
            Err(msg) => write_json(
                &mut stream,
                422,
                &json!({
                    "status": "ERROR",
                    "code": "DBT_ANALYSIS_ERROR",
                    "message": msg
                })
                .to_string(),
            ),
        };
    }

    let is_parse = request_line.starts_with("POST ")
        && matches!(
            path,
            "/v1/parse/column" | "/v1/parse-column" | "/parse-column"
        );
    if !is_parse {
        return write_json(
            &mut stream,
            404,
            &json!({
                "status":"ERROR",
                "code":"NOT_FOUND",
                "message":"use POST /v1/parse/column or POST /v1/dbt/analyze"
            })
            .to_string(),
        );
    }
    if body.len() > http_limits.max_http_body_bytes {
        return write_json(
            &mut stream,
            413,
            &json!({
                "status":"ERROR",
                "code":"PAYLOAD_TOO_LARGE",
                "message":"request body exceeds limit"
            })
            .to_string(),
        );
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct HttpReq {
        dialect: String,
        sql: String,
        #[serde(default)]
        default_schema: Option<String>,
        #[serde(default)]
        catalog_schema: Option<Value>,
        #[serde(default)]
        dialect_context: Option<Value>,
    }
    let req: HttpReq = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => {
            return write_json(
                &mut stream,
                422,
                &json!({
                    "status":"ERROR",
                    "code":"VALIDATION_ERROR",
                    "message":"request validation failed",
                    "detail":[{"loc":["body"],"type":"json_invalid","msg":"invalid JSON request body"}]
                })
                .to_string(),
            );
        }
    };
    if normalize_dialect(&req.dialect).is_none() {
        return write_json(
            &mut stream,
            422,
            &json!({
                "status":"ERROR",
                "code":"VALIDATION_ERROR",
                "message":"request validation failed",
                "detail":[{"loc":["body","dialect"],"type":"validation_error","msg":"unsupported dialect"}]
            })
            .to_string(),
        );
    }
    if req.sql.trim().is_empty() {
        return write_json(
            &mut stream,
            422,
            &json!({
                "status":"ERROR",
                "code":"VALIDATION_ERROR",
                "message":"request validation failed",
                "detail":[{"loc":["body","sql"],"type":"string_too_short","msg":"sql must be non-empty"}]
            })
            .to_string(),
        );
    }
    match parse_column_contract_isolated(
        &req.sql,
        &req.dialect,
        req.default_schema.as_deref(),
        req.catalog_schema.as_ref(),
        req.dialect_context,
        &WorkerLimits::default(),
    ) {
        Ok(resp_val) => {
            let body = serde_json::to_string(&resp_val).map_err(|e| e.to_string())?;
            write_json(&mut stream, 200, &body)
        }
        Err(e) => {
            let msg = e.to_string();
            let (code, status) = if msg.contains("byte limit") {
                (413, "PAYLOAD_TOO_LARGE")
            } else {
                (500, "ANALYZE_ERROR")
            };
            write_json(
                &mut stream,
                code,
                &json!({"status":"ERROR","code":status,"message": msg}).to_string(),
            )
        }
    }
}

fn dialects_payload() -> Value {
    let dialects = [
        "postgres",
        "mysql",
        "doris",
        "starrocks",
        "oracle",
        "spark",
        "hive",
        "tsql",
    ];
    let mut policies = serde_json::Map::new();
    for d in dialects {
        if let Ok(p) = identifier_policy(d) {
            policies.insert(d.to_string(), Value::String(p.to_string()));
        }
    }
    json!({
        "dialects": dialects,
        "identifierPolicies": policies
    })
}

fn contract_payload() -> Value {
    json!({
        "contractVersion": "1.0.0",
        "evidenceVersion": "1.2",
        "dbtContractVersion": DBT_CONTRACT_VERSION,
        "dbtEndpoints": ["/v1/dbt/analyze", "/v1/dbt/diff", "/v1/dbt/impact"],
        "parserVersion": ADAPTER_VERSION,
        "dialects": ["postgres","mysql","doris","starrocks","oracle","spark","hive","tsql"],
        "profiles": ["private", "public"]
    })
}

fn parse_column_response(
    result: &WorkerResult,
    dialect: &str,
    default_schema: Option<&str>,
) -> Value {
    format_parse_column_response(result, dialect, default_schema, "absent", None, None)
}

fn cmd_parse_column(args: &[String]) -> ExitCode {
    let mut dialect = "postgres".to_string();
    let mut sql_file: Option<String> = None;
    let mut default_schema: Option<String> = None;
    let mut catalog_file: Option<String> = None;
    let mut profile = "private".to_string();
    let mut process_isolated = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dialect" => {
                i += 1;
                dialect = args.get(i).cloned().unwrap_or_default();
            }
            "--sql-file" => {
                i += 1;
                sql_file = args.get(i).cloned();
            }
            "--default-schema" => {
                i += 1;
                default_schema = args.get(i).cloned();
            }
            "--catalog-file" => {
                i += 1;
                catalog_file = args.get(i).cloned();
            }
            "--profile" => {
                i += 1;
                profile = args.get(i).cloned().unwrap_or_else(|| "private".into());
            }
            "--process-isolated" => process_isolated = true,
            other => {
                eprintln!("unknown arg: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let Some(path) = sql_file else {
        eprintln!("--sql-file required");
        return ExitCode::from(2);
    };
    if normalize_dialect(&dialect).is_none() {
        eprintln!("unsupported dialect");
        return ExitCode::from(2);
    }
    let sql = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("read error: {e}");
            return ExitCode::from(1);
        }
    };
    let catalog_val: Option<Value> = match catalog_file {
        Some(cf) => match fs::read_to_string(&cf).and_then(|s| {
            serde_json::from_str(&s)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        }) {
            Ok(v) => Some(v),
            Err(e) => {
                eprintln!("catalog read error: {e}");
                return ExitCode::from(1);
            }
        },
        None => None,
    };
    let mut limits = WorkerLimits::for_profile(&profile);
    if profile == "public" || process_isolated {
        limits.isolate_process = true;
        let helper = match env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("current_exe: {e}");
                return ExitCode::from(1);
            }
        };
        match analyze_process_isolated(&helper, &sql, &dialect, &limits) {
            Ok(res) => {
                let env_val = format_parse_column_response(
                    &res,
                    &dialect,
                    default_schema.as_deref(),
                    "absent",
                    None,
                    None,
                );
                println!("{}", serde_json::to_string_pretty(&env_val).unwrap());
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("parse-column error: {e}");
                return ExitCode::from(1);
            }
        }
    }
    limits.isolate_process = false;
    match parse_column_contract_isolated(
        &sql,
        &dialect,
        default_schema.as_deref(),
        catalog_val.as_ref(),
        None,
        &limits,
    ) {
        Ok(val) => {
            println!("{}", serde_json::to_string_pretty(&val).unwrap());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("parse-column error: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_policy_eval(args: &[String]) -> ExitCode {
    let mut dialect = "postgres".to_string();
    let mut sql_file: Option<String> = None;
    let mut snapshot_file: Option<String> = None;
    let mut principal_file: Option<String> = None;
    let mut default_schema: Option<String> = None;
    let mut case_setting_provided = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dialect" => {
                i += 1;
                dialect = args.get(i).cloned().unwrap_or_default();
            }
            "--sql-file" => {
                i += 1;
                sql_file = args.get(i).cloned();
            }
            "--snapshot-file" => {
                i += 1;
                snapshot_file = args.get(i).cloned();
            }
            "--principal-file" => {
                i += 1;
                principal_file = args.get(i).cloned();
            }
            "--default-schema" => {
                i += 1;
                default_schema = args.get(i).cloned();
            }
            "--case-setting-provided" => case_setting_provided = true,
            other => {
                eprintln!("unknown arg: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let (Some(sp), Some(snp)) = (sql_file, snapshot_file) else {
        eprintln!("--sql-file and --snapshot-file required");
        return ExitCode::from(2);
    };
    let sql = match fs::read_to_string(&sp) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("read error: {e}");
            return ExitCode::from(1);
        }
    };
    let snap: PolicySnapshot = match fs::read_to_string(&snp).and_then(|s| {
        serde_json::from_str(&s)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("snapshot error: {e}");
            return ExitCode::from(1);
        }
    };
    let principal: Option<TrustedPrincipal> = match principal_file {
        Some(pf) => match fs::read_to_string(&pf).and_then(|s| {
            serde_json::from_str(&s)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        }) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("principal error: {e}");
                return ExitCode::from(1);
            }
        },
        None => None,
    };
    match evaluate_sql_policy_v1_isolated(
        &sql,
        &dialect,
        &snap,
        principal.as_ref(),
        default_schema.as_deref(),
        case_setting_provided,
        &WorkerLimits::default(),
    ) {
        Ok(report) => {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("policy-eval error: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_receipt_verify(args: &[String]) -> ExitCode {
    let mut receipt_file: Option<String> = None;
    let mut keys_file: Option<String> = None;
    let mut tenant: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--receipt-file" => {
                i += 1;
                receipt_file = args.get(i).cloned();
            }
            "--keys-file" => {
                i += 1;
                keys_file = args.get(i).cloned();
            }
            "--tenant" => {
                i += 1;
                tenant = args.get(i).cloned();
            }
            other => {
                eprintln!("unknown arg: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let (Some(rf), Some(kf), Some(tn)) = (receipt_file, keys_file, tenant) else {
        eprintln!("--receipt-file, --keys-file, and --tenant required");
        return ExitCode::from(2);
    };
    let r_raw = match fs::read_to_string(&rf) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("read receipt: {e}");
            return ExitCode::from(1);
        }
    };
    let k_raw = match fs::read_to_string(&kf) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("read keys: {e}");
            return ExitCode::from(1);
        }
    };
    match verify_decision_receipt_json(&r_raw, &k_raw, &tn) {
        Ok(ver) => {
            println!("{}", serde_json::to_string_pretty(&ver).unwrap());
            if ver.status == sqlward_policy::m6_receipt::ReceiptVerificationStatus::Verified {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("receipt-verify error: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_workflow_verify(args: &[String]) -> ExitCode {
    let mut bundle_file: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle-file" => {
                i += 1;
                bundle_file = args.get(i).cloned();
            }
            other => {
                eprintln!("unknown arg: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let Some(bf) = bundle_file else {
        eprintln!("--bundle-file required");
        return ExitCode::from(2);
    };
    let raw = match fs::read_to_string(&bf) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("read bundle: {e}");
            return ExitCode::from(1);
        }
    };
    match verify_workflow_evidence_json(&raw) {
        Ok(ver) => {
            let ok = ver
                .get("verified")
                .and_then(|b| b.as_bool())
                .unwrap_or(false);
            println!("{}", serde_json::to_string_pretty(&ver).unwrap());
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("workflow-verify error: {e}");
            ExitCode::from(1)
        }
    }
}

fn write_json(stream: &mut TcpStream, status: u16, body: &str) -> Result<(), String> {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(resp.as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(())
}

const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26", "2026-07-28"];

fn is_supported_mcp_version(ver: &str) -> bool {
    SUPPORTED_MCP_PROTOCOL_VERSIONS.contains(&ver)
}

fn unsupported_mcp_version_error(id: Value, provided: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32602,
            "message": format!("Unsupported MCP protocolVersion `{provided}`"),
            "data": {
                "code": "UNSUPPORTED_MCP_PROTOCOL_VERSION",
                "provided": provided,
                "supportedVersions": SUPPORTED_MCP_PROTOCOL_VERSIONS,
            }
        }
    })
}

fn cmd_mcp_stdio() -> ExitCode {
    // Bounded MCP JSON-RPC over stdio. Advisory/read-only tools only; never executes SQL.
    let max_frame = WorkerLimits::default().max_http_body_bytes;
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in BufReader::new(stdin.lock()).lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        if line.len() > max_frame {
            let err_resp = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {"code": -32600, "message": "JSON-RPC frame exceeds byte limit"}
            });
            let _ = writeln!(stdout, "{}", err_resp);
            let _ = stdout.flush();
            continue;
        }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        // Enforce strict fail-closed protocolVersion validation on stateless _meta requests
        if method != "initialize" && method != "notifications/initialized" {
            let req_ver = req
                .pointer("/params/_meta/protocolVersion")
                .or_else(|| req.pointer("/params/protocolVersion"))
                .or_else(|| req.get("protocolVersion"))
                .and_then(|v| v.as_str());
            if let Some(ver) = req_ver {
                if !is_supported_mcp_version(ver) {
                    let err_resp = unsupported_mcp_version_error(id, ver);
                    let _ = writeln!(stdout, "{}", err_resp);
                    let _ = stdout.flush();
                    continue;
                }
            }
        }
        let resp = match method {
            "initialize" => {
                let requested = req
                    .pointer("/params/protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("2024-11-05");
                if !is_supported_mcp_version(requested) {
                    unsupported_mcp_version_error(id, requested)
                } else {
                    json!({
                        "jsonrpc":"2.0","id":id,
                        "result":{
                            "protocolVersion": requested,
                            "capabilities":{"tools":{}},
                            "serverInfo":{"name":"sqlward-mcp","version":ADAPTER_VERSION,"promoted":true,"pythonRequired":false}
                        }
                    })
                }
            }
            "notifications/initialized" => continue,
            "tools/list" => json!({
                "jsonrpc":"2.0","id":id,
                "result":{"tools": mcp_tool_schemas()}
            }),
            "tools/call" => {
                let name = req
                    .pointer("/params/name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let args = req
                    .pointer("/params/arguments")
                    .cloned()
                    .unwrap_or(json!({}));
                match mcp_call(name, &args) {
                    Ok(content) => json!({
                        "jsonrpc":"2.0","id":id,
                        "result":{"content":[{"type":"text","text": content}], "isError": false}
                    }),
                    Err(e) => json!({
                        "jsonrpc":"2.0","id":id,
                        "result":{"content":[{"type":"text","text": e}], "isError": true}
                    }),
                }
            }
            _ => json!({
                "jsonrpc":"2.0","id":id,
                "error":{"code":-32601,"message":"method not found"}
            }),
        };
        let _ = writeln!(stdout, "{}", resp);
        let _ = stdout.flush();
    }
    ExitCode::SUCCESS
}

fn mcp_tool_schemas() -> Vec<Value> {
    let tools = [
        (
            "resolve_sql_lineage",
            "Analyze SQL lineage edges (advisory; never executes SQL)",
        ),
        (
            "inspect_column_provenance",
            "Upstream impact for a column key table|column",
        ),
        ("analyze_sql_impact", "Downstream impact for a column key"),
        (
            "check_schema_binding",
            "Report dialect identifier policy / binding notes",
        ),
        (
            "validate_sql_security",
            "Advisory: returns HALT_AND_ASK for unknowns; no execution",
        ),
        ("check_sensitive_lineage", "Advisory masking flags on edges"),
        (
            "verify_guardrail_receipt",
            "Verify evidence digest against provided graph digest",
        ),
        (
            "sqlward_semantic_context",
            "Retrieve a deterministic, byte-budgeted semantic ontology slice for structured query generation",
        ),
        (
            "sqlward_compile_semantic_query",
            "Compile a SemanticQuery offline with transitive column lineage, policy gate, and inputRequired hints",
        ),
    ];
    tools
        .iter()
        .map(|(name, desc)| {
            json!({
                "name": name,
                "description": desc,
                "inputSchema": {
                    "type":"object",
                    "properties":{
                        "dialect":{"type":"string"},
                        "sql":{"type":"string"},
                        "defaultSchema":{"type":["string","null"]},
                        "table":{"type":"string"},
                        "column":{"type":"string"},
                        "graphDigest":{"type":"string"},
                        "evidenceGraphDigest":{"type":"string"}
                    }
                }
            })
        })
        .collect()
}

fn mcp_call(name: &str, args: &Value) -> Result<String, String> {
    match name {
        "resolve_sql_lineage" | "check_sensitive_lineage" => {
            let sql = args
                .get("sql")
                .and_then(|v| v.as_str())
                .ok_or("sql required")?;
            let dialect = args
                .get("dialect")
                .and_then(|v| v.as_str())
                .unwrap_or("postgres");
            let default_schema = args.get("defaultSchema").and_then(|v| v.as_str());
            let opts = AnalyzeOptions {
                catalog: None,
                default_schema,
                case_sensitive_relations: None,
            };
            let result =
                analyze_bounded_with_options(sql, dialect, &WorkerLimits::default(), opts, None)
                    .map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&parse_column_response(
                &result,
                dialect,
                default_schema,
            ))
            .unwrap())
        }
        "inspect_column_provenance" => {
            let sql = args
                .get("sql")
                .and_then(|v| v.as_str())
                .ok_or("sql required")?;
            let dialect = args
                .get("dialect")
                .and_then(|v| v.as_str())
                .unwrap_or("postgres");
            let table = args
                .get("table")
                .and_then(|v| v.as_str())
                .ok_or("table required")?;
            let column = args
                .get("column")
                .and_then(|v| v.as_str())
                .ok_or("column required")?;
            let result = analyze_bounded_with_options(
                sql,
                dialect,
                &WorkerLimits::default(),
                AnalyzeOptions::default(),
                None,
            )
            .map_err(|e| e.to_string())?;
            let report = impact_upstream(&result.edges, table, column);
            Ok(serde_json::to_string_pretty(&report).unwrap())
        }
        "analyze_sql_impact" => {
            let sql = args
                .get("sql")
                .and_then(|v| v.as_str())
                .ok_or("sql required")?;
            let dialect = args
                .get("dialect")
                .and_then(|v| v.as_str())
                .unwrap_or("postgres");
            let table = args
                .get("table")
                .and_then(|v| v.as_str())
                .ok_or("table required")?;
            let column = args
                .get("column")
                .and_then(|v| v.as_str())
                .ok_or("column required")?;
            let result = analyze_bounded_with_options(
                sql,
                dialect,
                &WorkerLimits::default(),
                AnalyzeOptions::default(),
                None,
            )
            .map_err(|e| e.to_string())?;
            let report = impact_downstream(&result.edges, table, column);
            Ok(serde_json::to_string_pretty(&report).unwrap())
        }
        "check_schema_binding" => {
            let dialect = args
                .get("dialect")
                .and_then(|v| v.as_str())
                .unwrap_or("postgres");
            let policy = identifier_policy(dialect).map_err(|e| e.to_string())?;
            Ok(
                json!({"dialect": dialect, "identifierPolicy": policy, "action":"ADVISORY"})
                    .to_string(),
            )
        }
        "validate_sql_security" => {
            if let (Some(sql), Some(snap_val)) = (
                args.get("sql").and_then(|v| v.as_str()),
                args.get("snapshot"),
            ) {
                let dialect = args
                    .get("dialect")
                    .and_then(|v| v.as_str())
                    .unwrap_or("postgres");
                let snap: PolicySnapshot = serde_json::from_value(snap_val.clone())
                    .map_err(|e| format!("invalid snapshot: {e}"))?;
                let principal: Option<TrustedPrincipal> = match args.get("principal") {
                    Some(p) if !p.is_null() => Some(
                        serde_json::from_value(p.clone())
                            .map_err(|e| format!("invalid principal: {e}"))?,
                    ),
                    _ => None,
                };
                let report = evaluate_sql_policy_v1_isolated(
                    sql,
                    dialect,
                    &snap,
                    principal.as_ref(),
                    args.get("defaultSchema").and_then(|v| v.as_str()),
                    args.get("caseSettingProvided")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    &WorkerLimits::default(),
                )
                .map_err(|e| e.to_string())?;
                let action = if report.decision == sqlward_policy::m6_policy::PolicyDecision::Allow
                {
                    "CONTINUE"
                } else {
                    "HALT_AND_ASK"
                };
                return Ok(json!({
                    "action": action,
                    "report": report,
                    "sqlExecution": "forbidden",
                    "promoted": true
                })
                .to_string());
            }
            Ok(json!({
                "action":"HALT_AND_ASK",
                "reason":"advisory until policy snapshot supplied; never executes SQL",
                "sqlExecution":"forbidden",
                "promoted": true
            })
            .to_string())
        }
        "verify_guardrail_receipt" => {
            if let (Some(rec_val), Some(keys_val), Some(tenant)) = (
                args.get("receipt"),
                args.get("keys"),
                args.get("tenant").and_then(|v| v.as_str()),
            ) {
                let rec_str = serde_json::to_string(rec_val).map_err(|e| e.to_string())?;
                let keys_str = serde_json::to_string(keys_val).map_err(|e| e.to_string())?;
                let ver = verify_decision_receipt_json(&rec_str, &keys_str, tenant)?;
                return Ok(json!({
                    "verification": ver,
                    "promoted": true
                })
                .to_string());
            }
            let a = args
                .get("graphDigest")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let b = args
                .get("evidenceGraphDigest")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if a.is_empty() || b.is_empty() {
                return Err(
                    "receipt+keys+tenant or graphDigest+evidenceGraphDigest required".into(),
                );
            }
            Ok(json!({"match": a == b, "promoted": true}).to_string())
        }
        "sqlward_semantic_context" => {
            let ont: sqlward_semantic::OntologySnapshot = serde_json::from_value(
                args.get("ontologySnapshot")
                    .cloned()
                    .ok_or("ontologySnapshot required")?,
            )
            .map_err(|e| format!("invalid ontologySnapshot: {e}"))?;
            let schema: sqlward_semantic::PhysicalSchema = args
                .get("physicalSchema")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| format!("invalid physicalSchema: {e}"))?
                .unwrap_or_default();
            let snap = sqlward_semantic::prepare_semantic_snapshot(ont, schema, None)
                .map_err(|e| e.to_string())?;
            let req = sqlward_semantic::SemanticContextRequest {
                query_hint: args
                    .get("queryHint")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                focus_objects: args
                    .get("focusObjects")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default(),
                max_bytes: args
                    .get("maxBytes")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize),
                include_expressions: args
                    .get("includeExpressions")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            };
            let slice = sqlward_semantic::retrieve_semantic_context(&snap, &req);
            serde_json::to_string(&slice).map_err(|e| e.to_string())
        }
        "sqlward_compile_semantic_query" => {
            let ont: sqlward_semantic::OntologySnapshot = serde_json::from_value(
                args.get("ontologySnapshot")
                    .cloned()
                    .ok_or("ontologySnapshot required")?,
            )
            .map_err(|e| format!("invalid ontologySnapshot: {e}"))?;
            let schema: sqlward_semantic::PhysicalSchema = args
                .get("physicalSchema")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| format!("invalid physicalSchema: {e}"))?
                .unwrap_or_default();
            let policy: Option<sqlward_policy::m6_policy::PolicySnapshot> = args
                .get("policySnapshot")
                .cloned()
                .filter(|v| !v.is_null())
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| format!("invalid policySnapshot: {e}"))?;
            let query: sqlward_semantic::SemanticQuery =
                serde_json::from_value(args.get("query").cloned().ok_or("query required")?)
                    .map_err(|e| format!("invalid query: {e}"))?;
            let principal: Option<sqlward_policy::m6_policy::TrustedPrincipal> = args
                .get("principal")
                .cloned()
                .filter(|v| !v.is_null())
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| format!("invalid principal: {e}"))?;
            let options = sqlward_semantic::CompileOptions {
                compile_mode: args
                    .get("compileMode")
                    .cloned()
                    .filter(|v| !v.is_null())
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|e| format!("invalid compileMode: {e}"))?
                    .unwrap_or_default(),
                expected_policy_digest: args
                    .get("expectedPolicyDigest")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
            };
            let snap = sqlward_semantic::prepare_semantic_snapshot(ont, schema, policy)
                .map_err(|e| e.to_string())?;
            let res = sqlward_semantic::compile_semantic_query_with_options(
                &snap,
                &query,
                principal.as_ref(),
                &options,
            );
            serde_json::to_string(&res).map_err(|e| e.to_string())
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}
