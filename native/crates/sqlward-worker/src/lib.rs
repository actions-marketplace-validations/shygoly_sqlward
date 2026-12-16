//! Bounded native worker facade.
//!
//! Enforces input byte / statement / edge caps before returning results. Does not
//! execute SQL. Does not log raw SQL. Supports thread panic isolation and OS
//! process isolation via an external helper binary (`analyze-json` protocol).
//!
//! Public profile fails closed when required OS memory limits cannot be applied
//! on Unix (RLIMIT_AS). Full Linux cgroup verification remains thinner than the
//! Python public profile until M6 isolation acceptance.

use serde::{Deserialize, Serialize};
use sqlward_adapter_polyglot::{
    analyze_sql_with_options, extract_policy_facts_with_catalog, fold_ident, identifier_policy,
    normalize_dialect, AnalyzeOptions, AnalyzeResult, CatalogMap, ColumnAclCatalog,
    ExtractedPolicyFacts, ADAPTER_VERSION, UPSTREAM_PIN,
};
use sqlward_ir::{CatalogCompleteness, ColumnEdge, DependencyType};
use sqlward_lineage::{
    bound_graph_from_edges, canonical_graph_digest, impact_downstream, ImpactReport,
};
use sqlward_policy::m6_policy::{
    evaluate_policy_v1, evaluate_policy_v1_prepared, PolicyDecision, PolicyDecisionReport,
    PolicyDiagnostic, PolicyEvaluationInput, PolicySnapshot, PreparedPolicySnapshot,
    TrustedPrincipal, POLICY_CONTRACT_VERSION, POLICY_FUNCTION_REGISTRY_VERSION,
    POLICY_REASON_VERSION,
};
use sqlward_policy::m6_receipt::{
    verify_decision_receipt_v1, DecisionReceipt, ReceiptKey, ReceiptKeyRegistry, ReceiptKeyState,
    ReceiptVerification,
};
use sqlward_policy::{
    canonical_json_sha256, context_sha256, seal_evidence, sha256_hex, Decision, EvidenceBundle,
    ParseContextFingerprint, WorkflowEvidenceBundleV1,
};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use thiserror::Error;

pub const WORKER_VERSION: &str = "0.7.0";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WorkerLimits {
    /// `private` (default) or `public` (fail-closed OS limits + tighter caps).
    #[serde(default = "default_profile")]
    pub profile: String,
    pub max_input_bytes: usize,
    pub max_statements: usize,
    pub max_edges: usize,
    /// Soft wall-clock budget in milliseconds.
    pub max_wall_ms: u64,
    /// 0 = unset (private). Public profile requires > 0.
    pub max_memory_mb: usize,
    pub max_http_body_bytes: usize,
    pub isolate_process: bool,
}

fn default_profile() -> String {
    "private".into()
}

impl Default for WorkerLimits {
    fn default() -> Self {
        Self::for_profile("private")
    }
}

impl WorkerLimits {
    pub fn for_profile(profile: &str) -> Self {
        match profile {
            "public" => Self {
                profile: "public".into(),
                max_input_bytes: 65_536,
                max_statements: 10,
                max_edges: 2_000,
                max_wall_ms: 2_000,
                max_memory_mb: 256,
                max_http_body_bytes: 131_072,
                isolate_process: true,
            },
            _ => Self {
                profile: "private".into(),
                max_input_bytes: 2_000_000,
                max_statements: 64,
                max_edges: 50_000,
                max_wall_ms: 30_000,
                max_memory_mb: 0,
                max_http_body_bytes: 4 * 1024 * 1024,
                isolate_process: false,
            },
        }
    }

    pub fn to_evidence_dict(&self) -> serde_json::Value {
        serde_json::json!({
            "profile": self.profile,
            "max_http_body_bytes": self.max_http_body_bytes,
            "max_sql_bytes": self.max_input_bytes,
            "max_schema_tables": 2_000,
            "max_schema_columns_per_table": 1_000,
            "max_schema_total_columns": 50_000,
            "max_statements": self.max_statements,
            "max_tokens": 100_000,
            "max_nesting_depth": 64,
            "max_ast_nodes": 50_000,
            "max_scope_depth": 32,
            "max_edges": self.max_edges,
            "max_ipc_result_bytes": 8_388_608,
            "timeout_seconds": (self.max_wall_ms as f64) / 1000.0,
            "max_concurrency": 16,
            "max_memory_mb": self.max_memory_mb,
            "isolate_process": self.isolate_process,
        })
    }
}

#[derive(Debug, Error)]
pub enum WorkerError {
    #[error("input exceeds byte limit")]
    InputTooLarge,
    #[error("statement limit exceeded")]
    StatementLimit,
    #[error("edge limit exceeded")]
    EdgeLimit,
    #[error("cancelled")]
    Cancelled,
    #[error("wall clock budget exceeded")]
    DeadlineExceeded,
    #[error("adapter error: {0}")]
    Adapter(String),
    #[error("worker panic isolated")]
    PanicIsolated,
    #[error("worker thread join failed")]
    ThreadJoin,
    #[error("process isolation failed: {0}")]
    Process(String),
    #[error("process helper timed out")]
    ProcessTimeout,
    #[error("limit enforcement failed: {0}")]
    LimitEnforcement(String),
    #[error("public profile requires process isolation")]
    PublicRequiresIsolation,
}

/// JSON request for the OS-isolated helper (`sqlward analyze-json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChildAnalyzeRequest {
    pub sql: String,
    pub dialect: String,
    #[serde(default)]
    pub default_schema: Option<String>,
    /// Explicit case setting for mysql/tsql. Absent: as-written edge fields are omitted.
    #[serde(default)]
    pub case_sensitive_relations: Option<bool>,
    #[serde(default)]
    pub limits: WorkerLimits,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChildAnalyzeResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<WorkerResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn cancel(&self) {
        self.cancelled
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerResult {
    pub worker_version: String,
    pub adapter_version: String,
    pub upstream_pin: String,
    pub input_sha256: String,
    pub graph_digest: String,
    pub edge_count: usize,
    #[serde(default)]
    pub edges: Vec<ColumnEdge>,
    pub notes: Vec<String>,
    pub evidence: EvidenceBundle,
    pub impact_sample: Option<ImpactReport>,
    pub promoted: bool,
    /// Coarse status aligned with phase-1 HTTP: OK | INCONCLUSIVE | ERROR
    pub status: String,
    #[serde(default)]
    pub limits: WorkerLimits,
    #[serde(default)]
    pub os_limits_applied: bool,
}

pub fn analyze_bounded(
    sql: &str,
    dialect: &str,
    limits: &WorkerLimits,
) -> Result<WorkerResult, WorkerError> {
    analyze_bounded_with_options(sql, dialect, limits, AnalyzeOptions::default(), None)
}

pub fn analyze_bounded_with_options(
    sql: &str,
    dialect: &str,
    limits: &WorkerLimits,
    opts: AnalyzeOptions<'_>,
    cancel: Option<&CancelToken>,
) -> Result<WorkerResult, WorkerError> {
    if limits.profile == "public" && !limits.isolate_process {
        return Err(WorkerError::PublicRequiresIsolation);
    }
    if sql.len() > limits.max_input_bytes {
        return Err(WorkerError::InputTooLarge);
    }
    if cancel.map(|c| c.is_cancelled()).unwrap_or(false) {
        return Err(WorkerError::Cancelled);
    }
    let started = std::time::Instant::now();
    let result: AnalyzeResult = analyze_sql_with_options(sql, dialect, opts)
        .map_err(|e| WorkerError::Adapter(e.to_string()))?;
    if started.elapsed().as_millis() as u64 > limits.max_wall_ms {
        return Err(WorkerError::DeadlineExceeded);
    }
    if cancel.map(|c| c.is_cancelled()).unwrap_or(false) {
        return Err(WorkerError::Cancelled);
    }
    if result.ir.statements.len() > limits.max_statements {
        return Err(WorkerError::StatementLimit);
    }
    if result.edges.len() > limits.max_edges {
        return Err(WorkerError::EdgeLimit);
    }
    let graph = bound_graph_from_edges(result.edges.clone(), CatalogCompleteness::Absent);
    let digest = canonical_graph_digest(&graph).unwrap_or_default();
    let input_sha = sha256_hex(sql.as_bytes());
    let inconclusive = result.notes.iter().any(|n| {
        n.contains("UNSUPPORTED")
            || n == "unsupported_statement"
            || n == "NO_LINEAGE"
            || n.contains("INCONCLUSIVE")
            || n.contains("DIALECT_SETTING_REQUIRED")
            || n.contains("TARGET_COLUMNS_UNKNOWN")
    });
    let decision = if inconclusive {
        Decision::Inconclusive
    } else {
        Decision::Pass
    };
    let status = if inconclusive {
        "INCONCLUSIVE".to_string()
    } else {
        "OK".to_string()
    };
    let evidence = seal_evidence(&input_sha, &graph, decision, result.notes.clone());
    let impact_sample = result
        .edges
        .first()
        .map(|e| impact_downstream(&result.edges, &e.source_table, &e.source_column));
    Ok(WorkerResult {
        worker_version: WORKER_VERSION.into(),
        adapter_version: ADAPTER_VERSION.into(),
        upstream_pin: UPSTREAM_PIN.into(),
        input_sha256: input_sha,
        graph_digest: digest,
        edge_count: result.edges.len(),
        edges: result.edges,
        notes: result.notes,
        evidence,
        impact_sample,
        promoted: true,
        status,
        limits: limits.clone(),
        os_limits_applied: false,
    })
}

/// Run analysis on a dedicated large-stack thread and catch panics so callers
/// never observe an unwinding adapter crash. This is thread isolation, not OS
/// process isolation.
pub fn analyze_isolated(
    sql: &str,
    dialect: &str,
    limits: &WorkerLimits,
) -> Result<WorkerResult, WorkerError> {
    let sql = sql.to_string();
    let dialect = dialect.to_string();
    let limits = limits.clone();
    let handle = std::thread::Builder::new()
        .name("sqlward-worker".into())
        .stack_size(32 * 1024 * 1024)
        .spawn(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                analyze_bounded(&sql, &dialect, &limits)
            }))
            .unwrap_or(Err(WorkerError::PanicIsolated))
        })
        .map_err(|_| WorkerError::ThreadJoin)?;
    handle.join().map_err(|_| WorkerError::ThreadJoin)?
}

/// Apply OS resource limits in-process (intended for `analyze-json` child).
/// Returns whether memory limit was actually applied.
pub fn apply_os_limits(limits: &WorkerLimits) -> Result<bool, WorkerError> {
    let public = limits.profile == "public";
    if public && limits.max_memory_mb == 0 {
        return Err(WorkerError::LimitEnforcement(
            "public profile requires max_memory_mb > 0".into(),
        ));
    }
    if limits.max_memory_mb == 0 && limits.max_wall_ms == 0 {
        return Ok(false);
    }

    #[cfg(unix)]
    {
        // SAFETY: setrlimit is process-local; we only tighten limits for this helper.
        let mut memory_applied = false;
        if limits.max_memory_mb > 0 {
            let bytes = (limits.max_memory_mb as u64).saturating_mul(1024 * 1024);
            let lim = libc::rlimit {
                rlim_cur: bytes,
                rlim_max: bytes,
            };
            let rc = unsafe { libc::setrlimit(libc::RLIMIT_AS, &lim) };
            if rc == 0 {
                memory_applied = true;
            } else if public {
                return Err(WorkerError::LimitEnforcement(
                    "RLIMIT_AS unavailable in public profile".into(),
                ));
            }
        }
        if limits.max_wall_ms > 0 {
            let cpu_secs = limits.max_wall_ms.div_ceil(1000).max(1);
            let lim = libc::rlimit {
                rlim_cur: cpu_secs,
                rlim_max: cpu_secs,
            };
            let rc = unsafe { libc::setrlimit(libc::RLIMIT_CPU, &lim) };
            if rc != 0 && public {
                return Err(WorkerError::LimitEnforcement(
                    "RLIMIT_CPU unavailable in public profile".into(),
                ));
            }
        }
        Ok(memory_applied)
    }

    #[cfg(not(unix))]
    {
        if public {
            return Err(WorkerError::LimitEnforcement(
                "public profile OS limits unsupported on this platform".into(),
            ));
        }
        let _ = limits;
        Ok(false)
    }
}

/// Run analysis in a fresh OS process via `helper analyze-json` (stdin/stdout JSON).
pub fn analyze_process_isolated(
    helper_bin: &Path,
    sql: &str,
    dialect: &str,
    limits: &WorkerLimits,
) -> Result<WorkerResult, WorkerError> {
    if sql.len() > limits.max_input_bytes {
        return Err(WorkerError::InputTooLarge);
    }
    let req = ChildAnalyzeRequest {
        sql: sql.to_string(),
        dialect: dialect.to_string(),
        default_schema: None,
        case_sensitive_relations: None,
        limits: limits.clone(),
    };
    let payload = serde_json::to_vec(&req).map_err(|e| WorkerError::Process(e.to_string()))?;
    let mut child = Command::new(helper_bin)
        .arg("analyze-json")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| WorkerError::Process(format!("spawn: {e}")))?;
    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| WorkerError::Process("missing stdin".into()))?;
        stdin
            .write_all(&payload)
            .map_err(|e| WorkerError::Process(format!("stdin: {e}")))?;
    }
    let child_pid = child.id();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    let output = match rx.recv_timeout(std::time::Duration::from_millis(
        limits.max_wall_ms.max(100),
    )) {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return Err(WorkerError::Process(format!("wait: {e}"))),
        Err(_) => {
            #[cfg(unix)]
            unsafe {
                libc::kill(child_pid as i32, libc::SIGKILL);
            }
            #[cfg(not(unix))]
            {
                let _ = child_pid;
            }
            let _ = rx.recv_timeout(std::time::Duration::from_secs(2));
            return Err(WorkerError::ProcessTimeout);
        }
    };
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        let trimmed = if err.len() > 240 {
            format!("{}…", &err[..240])
        } else {
            err.to_string()
        };
        // Child may exit non-zero on LimitEnforcement
        if let Ok(resp) = serde_json::from_slice::<ChildAnalyzeResponse>(&output.stdout) {
            if let Some(e) = resp.error {
                if e.contains("limit enforcement") || e.contains("RLIMIT") {
                    return Err(WorkerError::LimitEnforcement(e));
                }
                return Err(WorkerError::Process(e));
            }
        }
        return Err(WorkerError::Process(format!(
            "exit={:?} stderr={trimmed}",
            output.status.code()
        )));
    }
    let resp: ChildAnalyzeResponse = serde_json::from_slice(&output.stdout)
        .map_err(|e| WorkerError::Process(format!("stdout json: {e}")))?;
    if resp.ok {
        resp.result
            .ok_or_else(|| WorkerError::Process("ok without result".into()))
    } else {
        let msg = resp.error.unwrap_or_else(|| "helper error".into());
        if msg.contains("limit enforcement") || msg.contains("RLIMIT") {
            Err(WorkerError::LimitEnforcement(msg))
        } else {
            Err(WorkerError::Process(msg))
        }
    }
}

/// Entry used by the helper binary: never prints SQL.
pub fn run_child_analyze_request(req: &ChildAnalyzeRequest) -> ChildAnalyzeResponse {
    let os_applied = match apply_os_limits(&req.limits) {
        Ok(v) => v,
        Err(e) => {
            return ChildAnalyzeResponse {
                ok: false,
                result: None,
                error: Some(e.to_string()),
            };
        }
    };
    let opts = AnalyzeOptions {
        catalog: None,
        default_schema: req.default_schema.as_deref(),
        case_sensitive_relations: req.case_sensitive_relations,
    };
    match analyze_bounded_with_options(&req.sql, &req.dialect, &req.limits, opts, None) {
        Ok(mut result) => {
            result.os_limits_applied = os_applied;
            ChildAnalyzeResponse {
                ok: true,
                result: Some(result),
                error: None,
            }
        }
        Err(e) => ChildAnalyzeResponse {
            ok: false,
            result: None,
            error: Some(e.to_string()),
        },
    }
}

fn parse_catalog_json(
    catalog_value: Option<&serde_json::Value>,
) -> Result<(Option<CatalogMap>, String, Option<String>), WorkerError> {
    let Some(val) = catalog_value else {
        return Ok((None, "absent".into(), None));
    };
    if val.is_null() {
        return Ok((None, "absent".into(), None));
    }
    let Some(obj) = val.as_object() else {
        return Err(WorkerError::Adapter(
            "catalogSchema must be a JSON object".into(),
        ));
    };
    if obj.is_empty() {
        let empty_sha = canonical_json_sha256(&serde_json::json!([]))
            .map_err(|e| WorkerError::Adapter(e.to_string()))?;
        return Ok((Some(CatalogMap::new()), "empty".into(), Some(empty_sha)));
    }
    let mut map = CatalogMap::new();
    let mut sorted_keys: Vec<&String> = obj.keys().collect();
    sorted_keys.sort();
    let mut entries = Vec::with_capacity(sorted_keys.len());
    for key in sorted_keys {
        let raw_entry = &obj[key];
        let (cols, complete) = if let Some(arr) = raw_entry.as_array() {
            let mut cols = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| WorkerError::Adapter("catalog column must be string".into()))?;
                cols.push(s.to_string());
            }
            (cols, true)
        } else if let Some(tbl) = raw_entry.as_object() {
            let arr = tbl
                .get("columns")
                .and_then(|c| c.as_array())
                .ok_or_else(|| WorkerError::Adapter("catalog table columns required".into()))?;
            let mut cols = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| WorkerError::Adapter("catalog column must be string".into()))?;
                cols.push(s.to_string());
            }
            let complete = tbl
                .get("complete")
                .and_then(|b| b.as_bool())
                .unwrap_or(true);
            (cols, complete)
        } else {
            return Err(WorkerError::Adapter(
                "invalid catalogSchema entry shape".into(),
            ));
        };
        entries.push(serde_json::json!([
            key,
            {"columns": cols.clone(), "complete": complete}
        ]));
        map.insert(key.clone(), cols);
    }
    let sha = canonical_json_sha256(&serde_json::Value::Array(entries))
        .map_err(|e| WorkerError::Adapter(e.to_string()))?;
    Ok((Some(map), "provided".into(), Some(sha)))
}

fn fold_namespace_part(
    part: &str,
    normalized_dialect: &str,
    dialect_context: Option<&serde_json::Value>,
) -> Option<String> {
    let trimmed = part.trim();
    if trimmed.is_empty() {
        return None;
    }
    let quoted = (trimmed.starts_with('"') && trimmed.ends_with('"'))
        || (trimmed.starts_with('`') && trimmed.ends_with('`'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'));
    let inner = if quoted && trimmed.len() >= 2 {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    match normalized_dialect {
        "postgres" => fold_ident(inner, "postgres", quoted).ok(),
        "oracle" => Some(if quoted {
            inner.to_string()
        } else {
            inner.to_ascii_uppercase()
        }),
        "mysql" => {
            let lctn = dialect_context
                .and_then(|c| c.get("lowerCaseTableNames"))
                .and_then(|v| v.as_i64());
            match lctn {
                Some(0) => Some(inner.to_string()),
                Some(1 | 2) => Some(inner.to_ascii_lowercase()),
                _ => None,
            }
        }
        "tsql" => {
            let coll = dialect_context
                .and_then(|c| c.get("collation"))
                .and_then(|v| v.as_str());
            match coll {
                Some("Latin1_General_100_BIN2") => Some(inner.to_string()),
                Some("Latin1_General_100_CI_AS") => Some(inner.to_ascii_lowercase()),
                _ => None,
            }
        }
        _ => Some(inner.to_ascii_lowercase()),
    }
}

fn effective_default_schema_fold(
    raw: &str,
    normalized_dialect: &str,
    dialect_context: Option<&serde_json::Value>,
) -> Option<serde_json::Value> {
    let stripped = raw.trim();
    if stripped.is_empty() {
        return None;
    }
    let parts: Vec<&str> = stripped.split('.').collect();
    let max_parts = if normalized_dialect == "tsql" { 2 } else { 1 };
    if parts.len() > max_parts {
        return None;
    }
    let mut folded = Vec::with_capacity(parts.len());
    for p in parts {
        folded.push(fold_namespace_part(p, normalized_dialect, dialect_context)?);
    }
    if folded.len() == 1 {
        Some(serde_json::json!(["__nocatalog__", folded[0]]))
    } else {
        Some(serde_json::json!([folded[0], folded[1]]))
    }
}

fn response_edge_sort_key(
    edge: &serde_json::Value,
) -> (String, String, String, String, String, String, String, bool) {
    (
        edge.get("dependencyType")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        edge.get("sourceTable")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        edge.get("sourceColumn")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        edge.get("targetTable")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        edge.get("targetColumn")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        edge.get("relation")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        edge.get("transformExpr")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        edge.get("maskingApplied")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    )
}

/// Format a `WorkerResult` into the public `ParseColumnResponse` contract envelope.
pub fn format_parse_column_response(
    result: &WorkerResult,
    dialect: &str,
    default_schema: Option<&str>,
    catalog_schema_state: &str,
    schema_sha256: Option<String>,
    dialect_context: Option<serde_json::Value>,
) -> serde_json::Value {
    let mut by_target: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
    for e in &result.edges {
        let dep = match e.dependency_type {
            DependencyType::Direct => "DIRECT",
            DependencyType::Indirect => "INDIRECT",
            DependencyType::Unknown => "UNKNOWN",
        };
        by_target
            .entry(e.target_table.clone())
            .or_default()
            .push(serde_json::json!({
                "sourceTable": e.source_table,
                "sourceColumn": e.source_column,
                "targetTable": e.target_table,
                "targetColumn": e.target_column,
                "dependencyType": dep,
                "relation": e.relation,
                "transformExpr": e.transform_expr,
                "maskingApplied": e.masking_applied
            }));
    }
    let mut statements: Vec<serde_json::Value> = by_target
        .into_iter()
        .map(|(target, mut edges)| {
            edges.sort_by_key(response_edge_sort_key);
            serde_json::json!({
                "targetTable": target,
                "edges": edges,
                "warnings": []
            })
        })
        .collect();
    statements.sort_by(|a, b| {
        let ta = a.get("targetTable").and_then(|v| v.as_str()).unwrap_or("");
        let tb = b.get("targetTable").and_then(|v| v.as_str()).unwrap_or("");
        ta.cmp(tb)
    });
    let diagnostics: Vec<serde_json::Value> = result
        .notes
        .iter()
        .filter(|n| {
            n.contains("UNSUPPORTED")
                || *n == "NO_LINEAGE"
                || n.contains("DIALECT_SETTING")
                || n.contains("TARGET_COLUMNS")
                || n.contains("INCONCLUSIVE")
        })
        .map(|n| {
            let severity = if result.status == "OK" {
                "INFO"
            } else if result.status == "INCONCLUSIVE" {
                "INCONCLUSIVE"
            } else {
                "ERROR"
            };
            serde_json::json!({
                "code": n,
                "severity": severity,
                "message": n,
                "statementIndex": serde_json::Value::Null
            })
        })
        .collect();
    let diagnostic_codes: Vec<String> = diagnostics
        .iter()
        .filter_map(|d| d.get("code").and_then(|c| c.as_str()).map(str::to_string))
        .collect();
    let normalized_dialect = normalize_dialect(dialect).unwrap_or(dialect);
    let mut policy = identifier_policy(dialect).unwrap_or("unknown").to_string();
    if dialect_context.is_none() && matches!(normalized_dialect, "mysql" | "tsql") {
        policy.push_str(",settings-unknown");
    } else if let Some(ctx) = &dialect_context {
        if normalized_dialect == "mysql" {
            let case = if ctx.get("lowerCaseTableNames").and_then(|v| v.as_i64()) == Some(0) {
                "case-sensitive"
            } else {
                "case-insensitive"
            };
            policy = format!("mysql:table-and-alias-{case},column-case-insensitive");
        } else if normalized_dialect == "tsql" {
            let case = if ctx.get("collation").and_then(|v| v.as_str())
                == Some("Latin1_General_100_BIN2")
            {
                "binary-case-sensitive"
            } else {
                "ascii-case-insensitive"
            };
            policy = format!("tsql:{case}");
        }
    }

    let (default_schema_state, default_schema_sha) = match default_schema {
        None => ("absent", None),
        Some(s) if s.trim().is_empty() => ("empty", None),
        Some(s) => {
            let stripped = s.trim();
            let effective = effective_default_schema_fold(
                stripped,
                normalized_dialect,
                dialect_context.as_ref(),
            );
            let payload = serde_json::json!({
                "raw": stripped,
                "effective": effective,
                "dialect": normalized_dialect
            });
            ("provided", canonical_json_sha256(&payload).ok())
        }
    };

    let limits = &result.limits;
    let effective_limits = limits.to_evidence_dict();
    let effective_limits_sha =
        canonical_json_sha256(&effective_limits).unwrap_or_else(|_| "hash-error".into());
    let cargo_lock_sha = sha256_hex(include_bytes!("../../../Cargo.lock"));
    let lock_digest = format!("sha256:{cargo_lock_sha}");
    let build_id = format!(
        "sha256:{}",
        sha256_hex(
            format!("native-cli:{ADAPTER_VERSION}:{UPSTREAM_PIN}:{cargo_lock_sha}").as_bytes()
        )
    );
    let evidence_version = "1.2".to_string();
    let sqlglot_compat_version = "0.14.4".to_string();
    let fp = ParseContextFingerprint {
        evidence_version: evidence_version.clone(),
        contract_version: "1.0.0".into(),
        parser_version: result.adapter_version.clone(),
        sqlglot_version: sqlglot_compat_version.clone(),
        dependency_lock_digest: lock_digest.clone(),
        build_source_identity: build_id.clone(),
        dialect_context: dialect_context.clone(),
        dialect: normalized_dialect.to_string(),
        identifier_policy: policy.clone(),
        default_schema_state: default_schema_state.to_string(),
        default_schema_sha256: default_schema_sha.clone(),
        catalog_schema_state: catalog_schema_state.to_string(),
        schema_sha256: schema_sha256.clone(),
        effective_limits_sha256: effective_limits_sha.clone(),
        input_sha256: result.input_sha256.clone(),
    };
    let context_sha = context_sha256(&fp).unwrap_or_else(|_| "hash-error".into());
    let normalized_statements: Vec<serde_json::Value> = statements
        .iter()
        .map(|stmt| {
            let edges = stmt
                .get("edges")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            serde_json::json!({
                "targetTable": stmt.get("targetTable").cloned().unwrap_or(serde_json::Value::Null),
                "edges": edges,
                "warningCount": stmt
                    .get("warnings")
                    .and_then(|w| w.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0)
            })
        })
        .collect();
    let normalized_diagnostics: Vec<serde_json::Value> = diagnostics
        .iter()
        .map(|d| {
            serde_json::json!({
                "code": d.get("code").cloned().unwrap_or(serde_json::Value::Null),
                "severity": d.get("severity").cloned().unwrap_or(serde_json::Value::Null),
                "statementIndex": d.get("statementIndex").cloned().unwrap_or(serde_json::Value::Null)
            })
        })
        .collect();
    let normalized = serde_json::json!({
        "status": result.status,
        "sqlHash": result.input_sha256,
        "statements": normalized_statements,
        "diagnostics": normalized_diagnostics,
        "evidence": {
            "evidenceVersion": evidence_version,
            "contractVersion": "1.0.0",
            "parserVersion": result.adapter_version,
            "dialect": normalized_dialect,
            "identifierPolicy": policy,
            "profile": limits.profile,
            "inputSha256": result.input_sha256,
            "effectiveLimitsSha256": effective_limits_sha,
            "contextSha256": context_sha,
            "statementCount": statements.len(),
            "diagnosticCodes": diagnostic_codes.clone(),
        }
    });
    serde_json::json!({
        "status": result.status,
        "sqlHash": result.input_sha256,
        "statements": statements,
        "diagnostics": diagnostics,
        "normalized": normalized,
        "nativeMeta": {
            "promoted": true,
            "status": "PROMOTED",
            "upstreamPin": result.upstream_pin,
            "graphDigest": result.graph_digest,
            "decision": result.evidence.decision,
            "reasonCodes": result.evidence.reason_codes,
            "osLimitsApplied": result.os_limits_applied
        },
        "evidence": {
            "evidenceVersion": evidence_version,
            "contractVersion": "1.0.0",
            "parserVersion": result.adapter_version,
            "sqlglotVersion": sqlglot_compat_version,
            "dependencyLockDigest": lock_digest,
            "buildSourceIdentity": build_id,
            "dialect": normalized_dialect,
            "identifierPolicy": policy,
            "dialectContext": dialect_context.unwrap_or(serde_json::Value::Null),
            "profile": limits.profile,
            "defaultSchemaState": default_schema_state,
            "defaultSchemaSha256": default_schema_sha,
            "catalogSchemaState": catalog_schema_state,
            "schemaSha256": schema_sha256,
            "runtimeEnvironment": serde_json::Value::Null,
            "inputSha256": result.input_sha256,
            "effectiveLimits": effective_limits,
            "effectiveLimitsSha256": effective_limits_sha,
            "contextSha256": context_sha,
            "statementCount": statements.len(),
            "diagnosticCodes": diagnostic_codes
        }
    })
}

/// Bounded panic-isolated `ParseColumnResponse` contract helper shared by CLI, HTTP, and PyO3.
pub fn parse_column_contract_isolated(
    sql: &str,
    dialect: &str,
    default_schema: Option<&str>,
    catalog_schema_json: Option<&serde_json::Value>,
    dialect_context_json: Option<serde_json::Value>,
    limits: &WorkerLimits,
) -> Result<serde_json::Value, WorkerError> {
    let (catalog_map, cs_state, cs_sha) = parse_catalog_json(catalog_schema_json)?;
    let case_sensitive = dialect_context_json.as_ref().and_then(|ctx| {
        if let Some(v) = ctx.get("lowerCaseTableNames").and_then(|x| x.as_i64()) {
            Some(v == 0)
        } else {
            ctx.get("collation")
                .and_then(|x| x.as_str())
                .map(|c| c == "Latin1_General_100_BIN2")
        }
    });
    let sql_owned = sql.to_string();
    let dialect_owned = dialect.to_string();
    let ds_owned = default_schema.map(str::to_string);
    let limits_owned = limits.clone();
    let handle = std::thread::Builder::new()
        .name("sqlward-parse-column".into())
        .stack_size(32 * 1024 * 1024)
        .spawn(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let opts = AnalyzeOptions {
                    catalog: catalog_map.as_ref(),
                    default_schema: ds_owned.as_deref(),
                    case_sensitive_relations: case_sensitive,
                };
                analyze_bounded_with_options(&sql_owned, &dialect_owned, &limits_owned, opts, None)
            }))
            .unwrap_or(Err(WorkerError::PanicIsolated))
        })
        .map_err(|_| WorkerError::ThreadJoin)?;
    let result = handle.join().map_err(|_| WorkerError::ThreadJoin)??;
    Ok(format_parse_column_response(
        &result,
        dialect,
        default_schema,
        &cs_state,
        cs_sha,
        dialect_context_json,
    ))
}

/// Tenant- and policy-isolated prepared evaluation session for high-throughput native
/// evaluation over large catalogs (100 / 1000 / 5000+ tables).
///
/// Pre-validates, pre-normalizes, and pre-indexes the `PolicySnapshot` and `ColumnAclCatalog`
/// ONCE, and maintains a bounded IR/AST fact cache (cap 256 entries) strictly scoped to a single
/// `(tenant_id, policy_digest, catalog_version)` tuple. Never shares state across tenants and
/// never serves cached ALLOW for stale catalogs.
pub struct PreparedPolicySession {
    tenant_id: String,
    prepared: PreparedPolicySnapshot,
    acl_catalog: Option<ColumnAclCatalog>,
    facts_cache: std::sync::Mutex<std::collections::HashMap<String, ExtractedPolicyFacts>>,
    cache_order: std::sync::Mutex<std::collections::VecDeque<String>>,
    max_cache_entries: usize,
    max_input_bytes: usize,
}

impl PreparedPolicySession {
    pub fn new(
        tenant_id: impl Into<String>,
        snapshot: &PolicySnapshot,
        limits: &WorkerLimits,
    ) -> Self {
        let prepared = PreparedPolicySnapshot::prepare(snapshot);
        let acl_catalog = if prepared.requires_column_acl {
            let mut cat = ColumnAclCatalog::default();
            for (k, rel) in &prepared.normalized.relations {
                if let Some(cols) = &rel.columns {
                    cat.table_columns.insert(k.clone(), cols.clone());
                }
                if rel.kind.eq_ignore_ascii_case("view") || rel.view_sql.is_some() {
                    cat.views.insert(k.clone(), rel.view_sql.clone());
                }
            }
            cat.build_index();
            Some(cat)
        } else {
            None
        };
        Self {
            tenant_id: tenant_id.into(),
            prepared,
            acl_catalog,
            facts_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
            cache_order: std::sync::Mutex::new(std::collections::VecDeque::new()),
            max_cache_entries: 256,
            max_input_bytes: limits.max_input_bytes,
        }
    }

    pub fn policy_digest(&self) -> &str {
        &self.prepared.identity.digest
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn evaluate(
        &self,
        sql: &str,
        dialect: &str,
        principal: Option<&TrustedPrincipal>,
        default_schema: Option<&str>,
        case_setting_provided: bool,
    ) -> PolicyDecisionReport {
        let sql_hash = sha256_hex(sql.as_bytes());
        // Strict tenant isolation: never allow a principal from another tenant to use this session.
        if let Some(p) = principal {
            if p.tenant_id.as_deref() != Some(self.tenant_id.as_str()) {
                return PolicyDecisionReport {
                    contract_version: POLICY_CONTRACT_VERSION.into(),
                    reason_code_version: POLICY_REASON_VERSION.into(),
                    function_registry_version: POLICY_FUNCTION_REGISTRY_VERSION.into(),
                    decision: PolicyDecision::Deny,
                    parse_status: "SKIPPED".into(),
                    sql_hash,
                    statement_count: 0,
                    policy_snapshot: self.prepared.identity.clone(),
                    principal: Some(p.clone()),
                    statements: Vec::new(),
                    reason_codes: vec!["POLICY_DENIED_PRINCIPAL".into()],
                    reason_details: vec![
                        "trusted principal tenant does not match prepared policy session tenant"
                            .into(),
                    ],
                    diagnostics: vec![PolicyDiagnostic {
                        code: "POLICY_SESSION_TENANT_MISMATCH".into(),
                        severity: "ERROR".into(),
                        message: "cross-tenant prepared session access denied".into(),
                        statement_index: None,
                    }],
                };
            }
        }

        let cache_key = format!(
            "{}|{}|{}|{}",
            dialect.to_ascii_lowercase(),
            default_schema.unwrap_or(""),
            case_setting_provided,
            sql_hash
        );

        let facts = if !self.prepared.normalized.catalog_stale {
            let cached = self
                .facts_cache
                .lock()
                .ok()
                .and_then(|m| m.get(&cache_key).cloned());
            if let Some(hit) = cached {
                hit
            } else {
                let extracted = extract_policy_facts_with_catalog(
                    sql,
                    dialect,
                    default_schema,
                    self.max_input_bytes,
                    50_000,
                    case_setting_provided,
                    self.acl_catalog.as_ref(),
                );
                if let (Ok(mut map), Ok(mut order)) =
                    (self.facts_cache.lock(), self.cache_order.lock())
                {
                    if !map.contains_key(&cache_key) {
                        if map.len() >= self.max_cache_entries {
                            if let Some(oldest) = order.pop_front() {
                                map.remove(&oldest);
                            }
                        }
                        order.push_back(cache_key.clone());
                        map.insert(cache_key, extracted.clone());
                    }
                }
                extracted
            }
        } else {
            extract_policy_facts_with_catalog(
                sql,
                dialect,
                default_schema,
                self.max_input_bytes,
                50_000,
                case_setting_provided,
                self.acl_catalog.as_ref(),
            )
        };

        let eval_input = PolicyEvaluationInput {
            dialect: facts.dialect,
            sql_hash,
            has_dynamic_templates: facts.has_dynamic_templates,
            statements: facts.statements,
            parse_error: facts.parse_error,
            input_bounds_violation: facts.input_bounds_violation,
            ast_limit_violation: facts.ast_limit_violation,
            dialect_setting_required: facts.dialect_setting_required,
        };
        evaluate_policy_v1_prepared(&eval_input, &self.prepared, principal)
    }
}

/// Evaluate M6 `policy-decision/v1` on a panic-isolated worker thread. Never executes SQL.
pub fn evaluate_sql_policy_v1_isolated(
    sql: &str,
    dialect: &str,
    snapshot: &PolicySnapshot,
    principal: Option<&TrustedPrincipal>,
    default_schema: Option<&str>,
    case_setting_provided: bool,
    limits: &WorkerLimits,
) -> Result<PolicyDecisionReport, WorkerError> {
    let sql_owned = sql.to_string();
    let dialect_owned = dialect.to_string();
    let ds_owned = default_schema.map(str::to_string);
    let snap_owned = snapshot.clone();
    let principal_owned = principal.cloned();
    let max_bytes = limits.max_input_bytes;
    let handle = std::thread::Builder::new()
        .name("sqlward-policy-v1".into())
        .stack_size(32 * 1024 * 1024)
        .spawn(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let sql_hash = sha256_hex(sql_owned.as_bytes());
                let acl_catalog = if snap_owned.requires_column_acl() {
                    let mut cat = ColumnAclCatalog::default();
                    for (k, rel) in &snap_owned.relations {
                        if let Some(cols) = &rel.columns {
                            cat.table_columns.insert(k.clone(), cols.clone());
                        }
                        if rel.kind.eq_ignore_ascii_case("view") || rel.view_sql.is_some() {
                            cat.views.insert(k.clone(), rel.view_sql.clone());
                        }
                    }
                    Some(cat)
                } else {
                    None
                };
                let facts = extract_policy_facts_with_catalog(
                    &sql_owned,
                    &dialect_owned,
                    ds_owned.as_deref(),
                    max_bytes,
                    50_000,
                    case_setting_provided,
                    acl_catalog.as_ref(),
                );
                let eval_input = PolicyEvaluationInput {
                    dialect: facts.dialect,
                    sql_hash,
                    has_dynamic_templates: facts.has_dynamic_templates,
                    statements: facts.statements,
                    parse_error: facts.parse_error,
                    input_bounds_violation: facts.input_bounds_violation,
                    ast_limit_violation: facts.ast_limit_violation,
                    dialect_setting_required: facts.dialect_setting_required,
                };
                Ok(evaluate_policy_v1(
                    &eval_input,
                    &snap_owned,
                    principal_owned.as_ref(),
                ))
            }))
            .unwrap_or(Err(WorkerError::PanicIsolated))
        })
        .map_err(|_| WorkerError::ThreadJoin)?;
    handle.join().map_err(|_| WorkerError::ThreadJoin)?
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawReceiptKeyEntry {
    key_id: String,
    secret: String,
    #[serde(default = "default_active_state")]
    state: ReceiptKeyState,
}

fn default_active_state() -> ReceiptKeyState {
    ReceiptKeyState::Active
}

/// Offline verification of a `decision-receipt/v1` JSON payload against a JSON key list/registry.
pub fn verify_decision_receipt_json(
    receipt_json: &str,
    keys_json: &str,
    authorized_tenant: &str,
) -> Result<ReceiptVerification, String> {
    let receipt: DecisionReceipt =
        serde_json::from_str(receipt_json).map_err(|e| format!("invalid receipt JSON: {e}"))?;
    let val: serde_json::Value =
        serde_json::from_str(keys_json).map_err(|e| format!("invalid keys JSON: {e}"))?;
    let arr = if let Some(a) = val.as_array() {
        a.clone()
    } else if let Some(a) = val.get("keys").and_then(|k| k.as_array()) {
        a.clone()
    } else {
        return Err("keys JSON must be an array or {\"keys\": [...]}".into());
    };
    let mut keys = Vec::with_capacity(arr.len());
    for item in arr {
        let raw: RawReceiptKeyEntry =
            serde_json::from_value(item).map_err(|e| format!("invalid key entry: {e}"))?;
        keys.push(ReceiptKey::new(raw.key_id, raw.secret, raw.state)?);
    }
    let registry = ReceiptKeyRegistry::new(keys)?;
    Ok(verify_decision_receipt_v1(
        &receipt,
        &registry,
        authorized_tenant,
    ))
}

/// Offline verification of a `workflow-evidence/v1` JSON bundle.
pub fn verify_workflow_evidence_json(bundle_json: &str) -> Result<serde_json::Value, String> {
    let bundle: WorkflowEvidenceBundleV1 =
        serde_json::from_str(bundle_json).map_err(|e| format!("invalid bundle JSON: {e}"))?;
    match bundle.verify() {
        Ok(()) => Ok(serde_json::json!({
            "verified": true,
            "tamperDetected": false,
            "replayedDecision": bundle.decision,
            "reasonCodes": ["VERIFIED"],
        })),
        Err(err) => Ok(serde_json::json!({
            "verified": false,
            "tamperDetected": true,
            "replayedDecision": serde_json::Value::Null,
            "reasonCodes": [err.to_string()],
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_oversized_input() {
        let limits = WorkerLimits {
            max_input_bytes: 8,
            ..WorkerLimits::default()
        };
        let err = analyze_bounded("0123456789", "postgres", &limits).unwrap_err();
        assert!(matches!(err, WorkerError::InputTooLarge));
    }

    #[test]
    fn respects_cancel_token() {
        let token = CancelToken::new();
        token.cancel();
        let err = analyze_bounded_with_options(
            "SELECT 1",
            "postgres",
            &WorkerLimits::default(),
            AnalyzeOptions::default(),
            Some(&token),
        )
        .unwrap_err();
        assert!(matches!(err, WorkerError::Cancelled));
    }

    #[test]
    fn analyzes_g01_without_promotion_claim() {
        let sql = "INSERT INTO dws.order_summary (user_id, total_amt) SELECT o.user_id, SUM(COALESCE(o.amount, 0)) FROM ods.orders o WHERE o.status = 'PAID' GROUP BY o.user_id";
        let out = analyze_isolated(sql, "postgres", &WorkerLimits::default()).unwrap();
        assert!(out.promoted);
        assert!(out.edge_count >= 2);
        assert_eq!(out.upstream_pin, "polyglot-sql@0.14.4");
        assert!(out.impact_sample.is_some());
    }

    #[test]
    fn isolated_oversized_still_errors() {
        let limits = WorkerLimits {
            max_input_bytes: 4,
            ..WorkerLimits::default()
        };
        let err = analyze_isolated("too-large", "postgres", &limits).unwrap_err();
        assert!(matches!(err, WorkerError::InputTooLarge));
    }

    #[test]
    fn public_profile_requires_isolation_flag() {
        let mut limits = WorkerLimits::for_profile("public");
        limits.isolate_process = false;
        let err = analyze_bounded("SELECT 1", "postgres", &limits).unwrap_err();
        assert!(matches!(err, WorkerError::PublicRequiresIsolation));
    }

    #[test]
    fn public_profile_rejects_zero_memory() {
        let mut limits = WorkerLimits::for_profile("public");
        limits.max_memory_mb = 0;
        let err = apply_os_limits(&limits).unwrap_err();
        assert!(matches!(err, WorkerError::LimitEnforcement(_)));
    }

    #[cfg(unix)]
    #[test]
    fn unix_rlimit_as_soft_set_does_not_panic() {
        // Raising/setting a high ceiling should succeed when supported; some hosts
        // (esp. constrained macOS) may refuse RLIMIT_AS — private profile allows that.
        let limits = WorkerLimits {
            max_memory_mb: 8192,
            ..WorkerLimits::default()
        };
        let applied = apply_os_limits(&limits).unwrap();
        let _ = applied; // platform-dependent; public profile still fail-closed
    }
}
