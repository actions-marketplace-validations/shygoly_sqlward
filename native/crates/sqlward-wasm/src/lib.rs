//! SqlWard WASM runtime (`v0.3.0`): full 8-dialect SQL lineage, graph digest/impact,
//! M6 security policy, receipt/workflow-evidence verification, and pure-Rust domain adapters
//! (binding-report/v1, dbt, OMOP CDM 5.4, RobotDataOps, control-plane-interop/v1).
//!
//! Exposes both `#[wasm_bindgen]` bindings and a zero-glue C-ABI linear-memory
//! protocol (`sw_wasm_*`, with `lk_wasm_*` 0.x compatibility aliases) usable directly
//! via `WebAssembly.instantiate` in browsers, Node.js, Deno, Bun, and edge workers with
//! zero Python, zero native binary, and zero network/filesystem access.
//! Enforces strict input byte bounds (`MAX_WASM_INPUT_BYTES`). Never executes SQL.

use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlward_adapter_polyglot::{
    analyze_sql_with_options, extract_policy_facts_with_catalog, AnalyzeOptions, CatalogMap,
    ColumnAclCatalog, ExtractedPolicyFacts, ADAPTER_VERSION, UPSTREAM_PIN,
};
use sqlward_adapters::{
    bind::{build_binding_report, BindingReportRequest},
    context_retrieval::{retrieve_semantic_context, SemanticContextRequest},
    dbt::{
        analyze_dbt_project, diff_dbt_snapshots, impact_dbt_node, seal_dbt_snapshot,
        DbtDiffRequest, DbtImpactRequest, DbtProjectAnalysisRequest, DbtProjectSnapshot,
    },
    interop::{verify_local_entitlement, EntitlementVerifyRequest},
    omop::{
        analyze_mapping_impact, profile_omop_lineage, MappingImpactRequest, OmopProfileRequest,
    },
    robot::{query_robot_impact, RobotImpactQuery},
};
use sqlward_binding::{identifier_policy, normalize_dialect};
use sqlward_ir::{CatalogCompleteness, ColumnEdge, DependencyType, IR_SCHEMA_VERSION};
use sqlward_lineage::{
    bound_graph_from_edges, canonical_graph_digest, impact_downstream, impact_upstream,
};
use sqlward_policy::{
    m6_policy::{
        evaluate_policy_v1, evaluate_policy_v1_prepared, PolicyDecision, PolicyDecisionReport,
        PolicyDiagnostic, PolicyEvaluationInput, PolicySnapshot, PreparedPolicySnapshot,
        TrustedPrincipal, POLICY_CONTRACT_VERSION, POLICY_FUNCTION_REGISTRY_VERSION,
        POLICY_REASON_VERSION,
    },
    m6_receipt::{
        verify_decision_receipt_v1, DecisionReceipt, ReceiptKey, ReceiptKeyRegistry,
        ReceiptKeyState,
    },
    WorkflowEvidenceBundleV1,
};
use sqlward_semantic::{
    compile_semantic_query_with_options, import_apache_ossie, prepare_semantic_snapshot,
    retrieve_semantic_context as retrieve_ontology_context, CompileMode, CompileOptions,
    OntologySnapshot, PhysicalSchema, PreparedSemanticSnapshot,
    SemanticContextRequest as OntologyContextRequest, SemanticQuery,
};
use sqlward_semantic_core::{
    check_target_assignment, from_legacy_v1_snapshot, lower_relational_plan, to_legacy_v1_snapshot,
    validate_mapping_set, validate_typed_catalog, CanonicalDataType, OntologyDefinition,
    RelationalPlanIr, SemanticMappingSet, TypedSchemaCatalog,
};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::slice;
use wasm_bindgen::prelude::*;

pub const WASM_VERSION: &str = "0.7.0";
pub const MAX_WASM_INPUT_BYTES: usize = 1_048_576; // 1 MiB ceiling for single-SQL WASM payloads
pub const MAX_WASM_DBT_INPUT_BYTES: usize = 8 * 1_048_576; // 8 MiB ceiling for slimmed/batched dbt payloads

thread_local! {
    static LAST_RESULT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn set_last_result(bytes: Vec<u8>) {
    LAST_RESULT.with(|buf| {
        *buf.borrow_mut() = bytes;
    });
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let out = h.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn version_info_json() -> String {
    json!({
        "version": WASM_VERSION,
        "irSchemaVersion": IR_SCHEMA_VERSION,
        "adapterVersion": ADAPTER_VERSION,
        "upstreamPin": UPSTREAM_PIN,
        "maxInputBytes": MAX_WASM_INPUT_BYTES,
        "maxDbtInputBytes": MAX_WASM_DBT_INPUT_BYTES,
        "sqlParseInWasm": true,
        "pythonRequired": false,
        "promoted": true,
        "dialects": [
            "postgres", "mysql", "doris", "starrocks",
            "oracle", "spark", "hive", "tsql"
        ]
    })
    .to_string()
}

pub fn compute_graph_digest_bounded(edges_json: &str) -> Result<String, String> {
    if edges_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: edges_json exceeds 1 MiB limit".into());
    }
    let edges: Vec<ColumnEdge> =
        serde_json::from_str(edges_json).map_err(|e| format!("edges_json: {e}"))?;
    let graph = bound_graph_from_edges(edges, CatalogCompleteness::Absent);
    canonical_graph_digest(&graph).map_err(|e| e.to_string())
}

pub fn compute_impact_downstream_bounded(
    edges_json: &str,
    origin_table: &str,
    origin_column: &str,
) -> Result<String, String> {
    if edges_json.len() > MAX_WASM_INPUT_BYTES
        || origin_table.len() > 1024
        || origin_column.len() > 1024
    {
        return Err("WASM_INPUT_TOO_LARGE: input exceeds WASM bounds".into());
    }
    let edges: Vec<ColumnEdge> =
        serde_json::from_str(edges_json).map_err(|e| format!("edges_json: {e}"))?;
    let report = impact_downstream(&edges, origin_table, origin_column);
    serde_json::to_string(&report).map_err(|e| e.to_string())
}

pub fn compute_impact_upstream_bounded(
    edges_json: &str,
    origin_table: &str,
    origin_column: &str,
) -> Result<String, String> {
    if edges_json.len() > MAX_WASM_INPUT_BYTES
        || origin_table.len() > 1024
        || origin_column.len() > 1024
    {
        return Err("WASM_INPUT_TOO_LARGE: input exceeds WASM bounds".into());
    }
    let edges: Vec<ColumnEdge> =
        serde_json::from_str(edges_json).map_err(|e| format!("edges_json: {e}"))?;
    let report = impact_upstream(&edges, origin_table, origin_column);
    serde_json::to_string(&report).map_err(|e| e.to_string())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ParseColumnWasmReq {
    dialect: String,
    sql: String,
    #[serde(default)]
    default_schema: Option<String>,
    #[serde(default)]
    catalog_schema: Option<CatalogMap>,
}

pub fn parse_column_bounded(req_json: &str) -> Result<String, String> {
    if req_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: request exceeds 1 MiB limit".into());
    }
    let req: ParseColumnWasmReq =
        serde_json::from_str(req_json).map_err(|e| format!("parse request json: {e}"))?;
    if req.sql.trim().is_empty() {
        return Err("sql must be non-empty".into());
    }
    let norm_dialect =
        normalize_dialect(&req.dialect).ok_or_else(|| "unsupported dialect".to_string())?;
    let opts = AnalyzeOptions {
        catalog: req.catalog_schema.as_ref(),
        default_schema: req.default_schema.as_deref(),
        case_sensitive_relations: None,
    };
    let analyzed = analyze_sql_with_options(&req.sql, norm_dialect, opts)
        .map_err(|e| format!("analyze error: {e}"))?;
    let graph = bound_graph_from_edges(
        analyzed.edges.clone(),
        if req.catalog_schema.is_some() {
            CatalogCompleteness::Complete
        } else {
            CatalogCompleteness::Absent
        },
    );
    let graph_digest = canonical_graph_digest(&graph).map_err(|e| e.to_string())?;
    let mut by_target: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for e in &analyzed.edges {
        let dep = match e.dependency_type {
            DependencyType::Direct => "DIRECT",
            DependencyType::Indirect => "INDIRECT",
            DependencyType::Unknown => "UNKNOWN",
        };
        by_target
            .entry(e.target_table.clone())
            .or_default()
            .push(json!({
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
    let statements: Vec<Value> = by_target
        .into_iter()
        .map(|(target, edges)| json!({"targetTable": target, "edges": edges, "warnings": []}))
        .collect();
    let status = if analyzed.notes.iter().any(|n| {
        n.contains("INCONCLUSIVE")
            || n.contains("UNSUPPORTED")
            || n.contains("UNRESOLVED_COLUMN")
            || n.contains("TARGET_COLUMNS_UNKNOWN")
            || n.contains("DIALECT_SETTING_REQUIRED")
            || n.contains("CATALOG_CASE_COLLISION")
            || n.contains("star_without_")
            || n.contains("projection_arity_mismatch")
    }) {
        "INCONCLUSIVE"
    } else {
        "OK"
    };
    let out = json!({
        "status": status,
        "sqlHash": sha256_hex(req.sql.as_bytes()),
        "dialect": norm_dialect,
        "identifierPolicy": identifier_policy(norm_dialect).unwrap_or("unknown"),
        "graphDigest": graph_digest,
        "statements": statements,
        "notes": analyzed.notes,
        "runtime": "sqlward-wasm",
        "version": WASM_VERSION,
        "promoted": true
    });
    serde_json::to_string(&out).map_err(|e| e.to_string())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyEvalWasmReq {
    dialect: String,
    sql: String,
    snapshot: PolicySnapshot,
    #[serde(default)]
    principal: Option<TrustedPrincipal>,
    #[serde(default)]
    default_schema: Option<String>,
    #[serde(default)]
    case_setting_provided: bool,
}

pub fn evaluate_policy_bounded(req_json: &str) -> Result<String, String> {
    if req_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: request exceeds 1 MiB limit".into());
    }
    let req: PolicyEvalWasmReq =
        serde_json::from_str(req_json).map_err(|e| format!("policy request json: {e}"))?;
    let acl_catalog = if req.snapshot.requires_column_acl() {
        let mut cat = ColumnAclCatalog::default();
        for (k, rel) in &req.snapshot.relations {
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
        &req.sql,
        &req.dialect,
        req.default_schema.as_deref(),
        MAX_WASM_INPUT_BYTES,
        50_000,
        req.case_setting_provided,
        acl_catalog.as_ref(),
    );
    let eval_input = PolicyEvaluationInput {
        dialect: facts.dialect,
        sql_hash: sha256_hex(req.sql.as_bytes()),
        has_dynamic_templates: facts.has_dynamic_templates,
        statements: facts.statements,
        parse_error: facts.parse_error,
        input_bounds_violation: facts.input_bounds_violation,
        ast_limit_violation: facts.ast_limit_violation,
        dialect_setting_required: facts.dialect_setting_required,
    };
    let report = evaluate_policy_v1(&eval_input, &req.snapshot, req.principal.as_ref());
    serde_json::to_string(&report).map_err(|e| e.to_string())
}

const MAX_PREPARED_SESSIONS: usize = 16;
const MAX_PREPARED_FACTS_CACHE: usize = 256;

struct WasmPreparedSession {
    tenant_id: String,
    prepared: PreparedPolicySnapshot,
    acl_catalog: Option<ColumnAclCatalog>,
    facts_cache: HashMap<String, ExtractedPolicyFacts>,
    cache_order: VecDeque<String>,
}

struct WasmSessionStore {
    next_id: u64,
    sessions: HashMap<String, WasmPreparedSession>,
    order: VecDeque<String>,
}

impl WasmSessionStore {
    fn new() -> Self {
        Self {
            next_id: 1,
            sessions: HashMap::new(),
            order: VecDeque::new(),
        }
    }
}

thread_local! {
    static PREPARED_SESSIONS: RefCell<WasmSessionStore> = RefCell::new(WasmSessionStore::new());
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreparePolicyWasmReq {
    tenant_id: String,
    snapshot: PolicySnapshot,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreparedPolicyEvalWasmReq {
    handle: String,
    dialect: String,
    sql: String,
    #[serde(default)]
    principal: Option<TrustedPrincipal>,
    #[serde(default)]
    default_schema: Option<String>,
    #[serde(default)]
    case_setting_provided: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EvictPolicyWasmReq {
    handle: String,
}

/// Prepare and cache a tenant-scoped `PolicySnapshot` + indexed `ColumnAclCatalog` inside WASM
/// so warm queries against 100/1000/5000-table catalogs execute in O(1) without re-serializing
/// or re-indexing the catalog on every call.
pub fn prepare_policy_bounded(req_json: &str) -> Result<String, String> {
    if req_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: request exceeds 1 MiB limit".into());
    }
    let req: PreparePolicyWasmReq =
        serde_json::from_str(req_json).map_err(|e| format!("prepare policy json: {e}"))?;
    let tenant_id = req.tenant_id.trim().to_string();
    if tenant_id.is_empty() {
        return Err("tenantId must be non-empty".into());
    }
    let prepared = PreparedPolicySnapshot::prepare(&req.snapshot);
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

    let policy_digest = prepared.identity.digest.clone();
    let catalog_version = prepared.normalized.catalog_version.clone();
    let relation_count = prepared.normalized.relations.len();

    let handle = PREPARED_SESSIONS.with(|cell| {
        let mut store = cell.borrow_mut();
        let id = store.next_id;
        store.next_id = store.next_id.wrapping_add(1);
        let handle = format!("ps-{id}-{}", &policy_digest[..12]);
        if store.sessions.len() >= MAX_PREPARED_SESSIONS {
            if let Some(oldest) = store.order.pop_front() {
                store.sessions.remove(&oldest);
            }
        }
        store.order.push_back(handle.clone());
        store.sessions.insert(
            handle.clone(),
            WasmPreparedSession {
                tenant_id: tenant_id.clone(),
                prepared,
                acl_catalog,
                facts_cache: HashMap::new(),
                cache_order: VecDeque::new(),
            },
        );
        handle
    });

    Ok(json!({
        "handle": handle,
        "tenantId": tenant_id,
        "policyDigest": policy_digest,
        "catalogVersion": catalog_version,
        "relationCount": relation_count,
    })
    .to_string())
}

pub fn evaluate_policy_prepared_bounded(req_json: &str) -> Result<String, String> {
    if req_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: request exceeds 1 MiB limit".into());
    }
    let req: PreparedPolicyEvalWasmReq =
        serde_json::from_str(req_json).map_err(|e| format!("prepared eval json: {e}"))?;
    let sql_hash = sha256_hex(req.sql.as_bytes());
    let report = PREPARED_SESSIONS.with(|cell| -> Result<PolicyDecisionReport, String> {
        let mut store = cell.borrow_mut();
        let session = store
            .sessions
            .get_mut(&req.handle)
            .ok_or_else(|| "POLICY_SESSION_NOT_FOUND: unknown or evicted handle".to_string())?;

        if let Some(p) = &req.principal {
            if p.tenant_id.as_deref() != Some(session.tenant_id.as_str()) {
                return Ok(PolicyDecisionReport {
                    contract_version: POLICY_CONTRACT_VERSION.into(),
                    reason_code_version: POLICY_REASON_VERSION.into(),
                    function_registry_version: POLICY_FUNCTION_REGISTRY_VERSION.into(),
                    decision: PolicyDecision::Deny,
                    parse_status: "SKIPPED".into(),
                    sql_hash,
                    statement_count: 0,
                    policy_snapshot: session.prepared.identity.clone(),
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
                });
            }
        }

        let cache_key = format!(
            "{}|{}|{}|{}",
            req.dialect.to_ascii_lowercase(),
            req.default_schema.as_deref().unwrap_or(""),
            req.case_setting_provided,
            sql_hash
        );

        let facts = if !session.prepared.normalized.catalog_stale {
            if let Some(hit) = session.facts_cache.get(&cache_key) {
                hit.clone()
            } else {
                let extracted = extract_policy_facts_with_catalog(
                    &req.sql,
                    &req.dialect,
                    req.default_schema.as_deref(),
                    MAX_WASM_INPUT_BYTES,
                    50_000,
                    req.case_setting_provided,
                    session.acl_catalog.as_ref(),
                );
                if session.facts_cache.len() >= MAX_PREPARED_FACTS_CACHE {
                    if let Some(oldest) = session.cache_order.pop_front() {
                        session.facts_cache.remove(&oldest);
                    }
                }
                session.cache_order.push_back(cache_key.clone());
                session.facts_cache.insert(cache_key, extracted.clone());
                extracted
            }
        } else {
            extract_policy_facts_with_catalog(
                &req.sql,
                &req.dialect,
                req.default_schema.as_deref(),
                MAX_WASM_INPUT_BYTES,
                50_000,
                req.case_setting_provided,
                session.acl_catalog.as_ref(),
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
        Ok(evaluate_policy_v1_prepared(
            &eval_input,
            &session.prepared,
            req.principal.as_ref(),
        ))
    })?;
    serde_json::to_string(&report).map_err(|e| e.to_string())
}

struct WasmSemanticStore {
    next_id: u64,
    snapshots: HashMap<String, PreparedSemanticSnapshot>,
    order: VecDeque<String>,
}

impl WasmSemanticStore {
    fn new() -> Self {
        Self {
            next_id: 1,
            snapshots: HashMap::new(),
            order: VecDeque::new(),
        }
    }
}

thread_local! {
    static SEMANTIC_SESSIONS: RefCell<WasmSemanticStore> = RefCell::new(WasmSemanticStore::new());
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PrepareSemanticWasmReq {
    ontology_snapshot: OntologySnapshot,
    physical_schema: PhysicalSchema,
    #[serde(default)]
    policy_snapshot: Option<PolicySnapshot>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CompileSemanticWasmReq {
    handle: String,
    query: SemanticQuery,
    #[serde(default)]
    principal: Option<TrustedPrincipal>,
    #[serde(default)]
    compile_mode: Option<CompileMode>,
    #[serde(default)]
    expected_policy_digest: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EvictSemanticWasmReq {
    handle: String,
}

pub fn prepare_semantic_snapshot_bounded(req_json: &str) -> Result<String, String> {
    if req_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: request exceeds 1 MiB limit".into());
    }
    let req: PrepareSemanticWasmReq =
        serde_json::from_str(req_json).map_err(|e| format!("prepare semantic json: {e}"))?;
    match prepare_semantic_snapshot(
        req.ontology_snapshot,
        req.physical_schema,
        req.policy_snapshot,
    ) {
        Ok(prepared) => {
            let summary = prepared.summary();
            let policy_digest = prepared.policy_digest.clone();
            let catalog_digest = prepared.catalog_digest.clone();
            let digest_prefix: String = summary.snapshot_digest.chars().take(12).collect();
            let handle = SEMANTIC_SESSIONS.with(|cell| {
                let mut store = cell.borrow_mut();
                let id = store.next_id;
                store.next_id = store.next_id.wrapping_add(1);
                let handle = format!("sem-{id}-{digest_prefix}");
                if store.snapshots.len() >= MAX_PREPARED_SESSIONS {
                    if let Some(oldest) = store.order.pop_front() {
                        store.snapshots.remove(&oldest);
                    }
                }
                store.order.push_back(handle.clone());
                store.snapshots.insert(handle.clone(), prepared);
                handle
            });
            Ok(json!({
                "status": "OK",
                "handle": handle,
                "snapshotId": summary.snapshot_id,
                "dialect": summary.dialect,
                "snapshotDigest": summary.snapshot_digest,
                "policyDigest": policy_digest,
                "catalogDigest": catalog_digest,
                "logicalTableCount": summary.logical_table_count,
                "objectCount": summary.object_count,
                "mappingCount": summary.mapping_count,
                "linkCount": summary.link_count,
                "objectLineage": summary.object_lineage,
                "diagnostics": [],
            })
            .to_string())
        }
        Err(err) => Ok(json!({
            "status": "ERROR",
            "handle": Value::Null,
            "diagnostics": err.diagnostics,
        })
        .to_string()),
    }
}

pub fn compile_semantic_query_bounded(req_json: &str) -> Result<String, String> {
    if req_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: request exceeds 1 MiB limit".into());
    }
    let req: CompileSemanticWasmReq =
        serde_json::from_str(req_json).map_err(|e| format!("compile semantic json: {e}"))?;
    let result = SEMANTIC_SESSIONS.with(
        |cell| -> Result<sqlward_semantic::CompileSemanticResult, String> {
            let store = cell.borrow();
            let snapshot = store.snapshots.get(&req.handle).ok_or_else(|| {
                "SEMANTIC_SNAPSHOT_NOT_FOUND: unknown or evicted handle".to_string()
            })?;
            let options = CompileOptions {
                compile_mode: req.compile_mode.unwrap_or_default(),
                expected_policy_digest: req.expected_policy_digest.clone(),
            };
            Ok(compile_semantic_query_with_options(
                snapshot,
                &req.query,
                req.principal.as_ref(),
                &options,
            ))
        },
    )?;
    serde_json::to_string(&result).map_err(|e| e.to_string())
}

pub fn evict_semantic_snapshot_bounded(req_json: &str) -> Result<String, String> {
    if req_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: request exceeds 1 MiB limit".into());
    }
    let req: EvictSemanticWasmReq =
        serde_json::from_str(req_json).map_err(|e| format!("evict semantic json: {e}"))?;
    let removed = SEMANTIC_SESSIONS.with(|cell| {
        let mut store = cell.borrow_mut();
        store.order.retain(|h| h != &req.handle);
        store.snapshots.remove(&req.handle).is_some()
    });
    Ok(json!({ "evicted": removed, "handle": req.handle }).to_string())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TargetAssignmentCheckWasmReq {
    table: String,
    column: String,
    #[serde(default)]
    column_quoted: bool,
    #[serde(default)]
    source_type: Option<CanonicalDataType>,
    #[serde(default)]
    source_nullable: Option<bool>,
    #[serde(default)]
    has_validated_cast: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ValidateTypedCatalogWasmReq {
    #[serde(default)]
    catalog: Option<TypedSchemaCatalog>,
    #[serde(default)]
    legacy_physical_schema: Option<PhysicalSchema>,
    #[serde(default)]
    catalog_id: Option<String>,
    #[serde(default)]
    dialect: Option<String>,
    #[serde(default)]
    assignment_check: Option<TargetAssignmentCheckWasmReq>,
}

pub fn validate_typed_catalog_bounded(req_json: &str) -> Result<String, String> {
    if req_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: request exceeds 1 MiB limit".into());
    }
    let req: ValidateTypedCatalogWasmReq =
        serde_json::from_str(req_json).map_err(|e| format!("validate typed catalog json: {e}"))?;
    let catalog = if let Some(cat) = req.catalog {
        cat
    } else if let Some(legacy) = req.legacy_physical_schema {
        TypedSchemaCatalog::from_legacy_physical_schema(
            req.catalog_id.unwrap_or_else(|| "legacy-catalog".into()),
            req.dialect.unwrap_or_else(|| "postgres".into()),
            &legacy,
        )
    } else {
        return Err("validateTypedCatalog requires `catalog` or `legacyPhysicalSchema`".into());
    };
    let report = validate_typed_catalog(&catalog);
    let assignment = req.assignment_check.map(|chk| {
        if let Some(tbl) = catalog.find_table(&chk.table) {
            if let Some(col) = tbl.find_column(&chk.column, chk.column_quoted, &catalog.dialect) {
                serde_json::to_value(check_target_assignment(
                    &catalog.dialect,
                    chk.source_type.as_ref(),
                    chk.source_nullable,
                    col,
                    chk.has_validated_cast,
                ))
                .unwrap_or(Value::Null)
            } else {
                json!({
                    "compatible": false,
                    "typeCompatibility": "UNKNOWN_METADATA",
                    "diagnostics": [sqlward_semantic_core::SemanticDiagnostic::error(
                        "TARGET_COLUMN_NOT_FOUND",
                        format!("Column `{}` not found on `{}`", chk.column, chk.table)
                    )]
                })
            }
        } else {
            json!({
                "compatible": false,
                "typeCompatibility": "UNKNOWN_METADATA",
                "diagnostics": [sqlward_semantic_core::SemanticDiagnostic::error(
                    "TARGET_TABLE_NOT_FOUND",
                    format!("Table `{}` not found in catalog", chk.table)
                )]
            })
        }
    });
    Ok(json!({
        "report": report,
        "catalog": catalog,
        "assignment": assignment,
    })
    .to_string())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ValidateDecoupledMappingWasmReq {
    #[serde(default)]
    ontology: Option<OntologyDefinition>,
    #[serde(default)]
    catalog: Option<TypedSchemaCatalog>,
    #[serde(default)]
    mapping_set: Option<SemanticMappingSet>,
    #[serde(default)]
    legacy_snapshot: Option<OntologySnapshot>,
    #[serde(default)]
    legacy_physical_schema: Option<PhysicalSchema>,
    #[serde(default)]
    lower_to_v1: bool,
}

pub fn validate_decoupled_mapping_bounded(req_json: &str) -> Result<String, String> {
    if req_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: request exceeds 1 MiB limit".into());
    }
    let req: ValidateDecoupledMappingWasmReq = serde_json::from_str(req_json)
        .map_err(|e| format!("validate decoupled mapping json: {e}"))?;
    let (ontology, catalog, mapping_set) = if let (Some(o), Some(c), Some(m)) =
        (req.ontology, req.catalog, req.mapping_set)
    {
        (o, c, m)
    } else if let (Some(snap), Some(schema)) = (req.legacy_snapshot, req.legacy_physical_schema) {
        from_legacy_v1_snapshot(&snap, &schema)
    } else {
        return Err(
                "validateDecoupledMapping requires (ontology, catalog, mappingSet) or (legacySnapshot, legacyPhysicalSchema)"
                    .into(),
            );
    };
    let report = validate_mapping_set(&ontology, &catalog, &mapping_set);
    let lowered_v1 = if req.lower_to_v1 {
        match to_legacy_v1_snapshot(&ontology, &catalog, &mapping_set) {
            Ok(v1) => Some(json!({ "ok": true, "snapshot": v1, "diagnostics": [] })),
            Err(diags) => {
                Some(json!({ "ok": false, "snapshot": Value::Null, "diagnostics": diags }))
            }
        }
    } else {
        None
    };
    Ok(json!({
        "report": report,
        "ontology": ontology,
        "catalog": catalog,
        "mappingSet": mapping_set,
        "loweredV1": lowered_v1,
    })
    .to_string())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LowerRelationalPlanWasmReq {
    plan: RelationalPlanIr,
    #[serde(default)]
    catalog: Option<TypedSchemaCatalog>,
}

pub fn lower_relational_plan_bounded(req_json: &str) -> Result<String, String> {
    if req_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: request exceeds 1 MiB limit".into());
    }
    let req: LowerRelationalPlanWasmReq =
        serde_json::from_str(req_json).map_err(|e| format!("lower relational plan json: {e}"))?;
    let result = lower_relational_plan(&req.plan, req.catalog.as_ref());
    serde_json::to_string(&result).map_err(|e| e.to_string())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImportOssieWasmReq {
    model: Value,
    #[serde(default = "default_ossie_dialect")]
    dialect: String,
}

fn default_ossie_dialect() -> String {
    "postgres".to_string()
}

pub fn import_apache_ossie_bounded(req_json: &str) -> Result<String, String> {
    if req_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: request exceeds 1 MiB limit".into());
    }
    let req: ImportOssieWasmReq =
        serde_json::from_str(req_json).map_err(|e| format!("import apache ossie json: {e}"))?;
    let result = import_apache_ossie(&req.model, &req.dialect);
    serde_json::to_string(&result).map_err(|e| e.to_string())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RetrieveSemanticContextWasmReq {
    #[serde(default)]
    handle: Option<String>,
    #[serde(default)]
    ontology_snapshot: Option<OntologySnapshot>,
    #[serde(default)]
    physical_schema: Option<PhysicalSchema>,
    #[serde(default)]
    query_hint: Option<String>,
    #[serde(default)]
    focus_objects: Vec<String>,
    #[serde(default)]
    max_bytes: Option<usize>,
    #[serde(default)]
    include_expressions: bool,
}

pub fn retrieve_semantic_context_bounded(req_json: &str) -> Result<String, String> {
    if req_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: request exceeds 1 MiB limit".into());
    }
    let req: RetrieveSemanticContextWasmReq = serde_json::from_str(req_json)
        .map_err(|e| format!("retrieve semantic context json: {e}"))?;
    let ctx_req = OntologyContextRequest {
        query_hint: req.query_hint,
        focus_objects: req.focus_objects,
        max_bytes: req.max_bytes,
        include_expressions: req.include_expressions,
    };
    if let Some(handle) = req.handle {
        let slice = SEMANTIC_SESSIONS.with(|cell| {
            let store = cell.borrow();
            let snap = store.snapshots.get(&handle).ok_or_else(|| {
                "SEMANTIC_SNAPSHOT_NOT_FOUND: unknown or evicted handle".to_string()
            })?;
            Ok::<_, String>(retrieve_ontology_context(snap, &ctx_req))
        })?;
        return serde_json::to_string(&slice).map_err(|e| e.to_string());
    }
    if let Some(ont) = req.ontology_snapshot {
        let schema = req.physical_schema.unwrap_or_default();
        let snap = prepare_semantic_snapshot(ont, schema, None).map_err(|e| e.to_string())?;
        let slice = retrieve_ontology_context(&snap, &ctx_req);
        return serde_json::to_string(&slice).map_err(|e| e.to_string());
    }
    Err("retrieveSemanticContext requires `handle` or `ontologySnapshot`".into())
}

pub fn evict_policy_bounded(req_json: &str) -> Result<String, String> {
    if req_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: request exceeds 1 MiB limit".into());
    }
    let req: EvictPolicyWasmReq =
        serde_json::from_str(req_json).map_err(|e| format!("evict policy json: {e}"))?;
    let removed = PREPARED_SESSIONS.with(|cell| {
        let mut store = cell.borrow_mut();
        store.order.retain(|h| h != &req.handle);
        store.sessions.remove(&req.handle).is_some()
    });
    Ok(json!({ "evicted": removed, "handle": req.handle }).to_string())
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReceiptVerifyWasmReq {
    receipt: DecisionReceipt,
    keys: Value,
    tenant: String,
}

pub fn verify_receipt_bounded(req_json: &str) -> Result<String, String> {
    if req_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: request exceeds 1 MiB limit".into());
    }
    let req: ReceiptVerifyWasmReq =
        serde_json::from_str(req_json).map_err(|e| format!("receipt request json: {e}"))?;
    let arr = if let Some(a) = req.keys.as_array() {
        a.clone()
    } else if let Some(a) = req.keys.get("keys").and_then(|k| k.as_array()) {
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
    let ver = verify_decision_receipt_v1(&req.receipt, &registry, &req.tenant);
    serde_json::to_string(&ver).map_err(|e| e.to_string())
}

pub fn verify_workflow_bounded(bundle_json: &str) -> Result<String, String> {
    if bundle_json.len() > MAX_WASM_INPUT_BYTES {
        return Err("WASM_INPUT_TOO_LARGE: bundle exceeds 1 MiB limit".into());
    }
    let bundle: WorkflowEvidenceBundleV1 =
        serde_json::from_str(bundle_json).map_err(|e| format!("workflow bundle json: {e}"))?;
    let val = match bundle.verify() {
        Ok(()) => json!({
            "verified": true,
            "tamperDetected": false,
            "replayedDecision": bundle.decision,
            "reasonCodes": ["VERIFIED"],
        }),
        Err(err) => json!({
            "verified": false,
            "tamperDetected": true,
            "replayedDecision": Value::Null,
            "reasonCodes": [err.to_string()],
        }),
    };
    serde_json::to_string(&val).map_err(|e| e.to_string())
}

pub fn dispatch_adapter_with_limit<Req, Resp, F>(
    req_json: &str,
    max_bytes: usize,
    f: F,
) -> Result<String, String>
where
    Req: for<'de> Deserialize<'de>,
    Resp: serde::Serialize,
    F: FnOnce(&Req) -> Result<Resp, String>,
{
    if req_json.len() > max_bytes {
        return Err(format!(
            "WASM_INPUT_TOO_LARGE: request exceeds {max_bytes} byte limit"
        ));
    }
    let req: Req = serde_json::from_str(req_json).map_err(|e| format!("request json: {e}"))?;
    let resp = f(&req)?;
    serde_json::to_string(&resp).map_err(|e| e.to_string())
}

pub fn dispatch_adapter_bounded<Req, Resp, F>(req_json: &str, f: F) -> Result<String, String>
where
    Req: for<'de> Deserialize<'de>,
    Resp: serde::Serialize,
    F: FnOnce(&Req) -> Result<Resp, String>,
{
    dispatch_adapter_with_limit(req_json, MAX_WASM_INPUT_BYTES, f)
}

#[wasm_bindgen]
pub fn sqlward_wasm_version() -> String {
    format!(
        "{WASM_VERSION};ir={IR_SCHEMA_VERSION};maxBytes={MAX_WASM_INPUT_BYTES};sqlParse=true;promoted=true"
    )
}

#[wasm_bindgen]
pub fn prepare_semantic_snapshot_json(req_json: &str) -> Result<String, JsValue> {
    prepare_semantic_snapshot_bounded(req_json).map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen]
pub fn compile_semantic_query_json(req_json: &str) -> Result<String, JsValue> {
    compile_semantic_query_bounded(req_json).map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen]
pub fn evict_semantic_snapshot_json(req_json: &str) -> Result<String, JsValue> {
    evict_semantic_snapshot_bounded(req_json).map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen]
pub fn graph_digest_from_edges_json(edges_json: &str) -> Result<String, JsValue> {
    compute_graph_digest_bounded(edges_json).map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen]
pub fn impact_downstream_json(
    edges_json: &str,
    origin_table: &str,
    origin_column: &str,
) -> Result<String, JsValue> {
    compute_impact_downstream_bounded(edges_json, origin_table, origin_column)
        .map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen]
pub fn impact_upstream_json(
    edges_json: &str,
    origin_table: &str,
    origin_column: &str,
) -> Result<String, JsValue> {
    compute_impact_upstream_bounded(edges_json, origin_table, origin_column)
        .map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen]
pub fn parse_column_json(req_json: &str) -> Result<String, JsValue> {
    parse_column_bounded(req_json).map_err(|e| JsValue::from_str(&e))
}

#[wasm_bindgen]
pub fn evaluate_policy_json(req_json: &str) -> Result<String, JsValue> {
    evaluate_policy_bounded(req_json).map_err(|e| JsValue::from_str(&e))
}

// ---------------------------------------------------------------------------
// Zero-glue C-ABI linear memory exports for raw `WebAssembly.instantiate`
// Return code: 0 = OK (`sw_wasm_last_ptr`/`sw_wasm_last_len` hold UTF-8 output),
//              1 = error (`sw_wasm_last_ptr`/`sw_wasm_last_len` hold UTF-8 error).
// 0.x `lk_wasm_*` forwarding aliases are preserved for compatibility.
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn sw_wasm_max_input_bytes() -> usize {
    MAX_WASM_INPUT_BYTES
}

#[no_mangle]
pub extern "C" fn sw_wasm_max_dbt_input_bytes() -> usize {
    MAX_WASM_DBT_INPUT_BYTES
}

#[no_mangle]
pub extern "C" fn lk_wasm_max_input_bytes() -> usize {
    sw_wasm_max_input_bytes()
}

#[no_mangle]
pub extern "C" fn sw_wasm_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_WASM_DBT_INPUT_BYTES * 2 {
        return std::ptr::null_mut();
    }
    let mut buf = Vec::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

#[no_mangle]
pub extern "C" fn lk_wasm_alloc(len: usize) -> *mut u8 {
    sw_wasm_alloc(len)
}

/// # Safety
/// `ptr` and `cap` must originate from `sw_wasm_alloc(cap)` / `lk_wasm_alloc(cap)`.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_dealloc(ptr: *mut u8, cap: usize) {
    if !ptr.is_null() && cap > 0 {
        drop(Vec::from_raw_parts(ptr, 0, cap));
    }
}

/// # Safety
/// `ptr` and `cap` must originate from `lk_wasm_alloc(cap)`.
#[no_mangle]
pub unsafe extern "C" fn lk_wasm_dealloc(ptr: *mut u8, cap: usize) {
    sw_wasm_dealloc(ptr, cap);
}

#[no_mangle]
pub extern "C" fn sw_wasm_last_ptr() -> *const u8 {
    LAST_RESULT.with(|buf| buf.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn lk_wasm_last_ptr() -> *const u8 {
    sw_wasm_last_ptr()
}

#[no_mangle]
pub extern "C" fn sw_wasm_last_len() -> usize {
    LAST_RESULT.with(|buf| buf.borrow().len())
}

#[no_mangle]
pub extern "C" fn lk_wasm_last_len() -> usize {
    sw_wasm_last_len()
}

#[no_mangle]
pub extern "C" fn sw_wasm_version_info() -> i32 {
    set_last_result(version_info_json().into_bytes());
    0
}

unsafe fn read_utf8<'a>(ptr: *const u8, len: usize) -> Result<&'a str, String> {
    if len == 0 {
        return Ok("");
    }
    if ptr.is_null() {
        return Err("null input pointer".into());
    }
    let bytes = slice::from_raw_parts(ptr, len);
    std::str::from_utf8(bytes).map_err(|e| format!("invalid utf-8: {e}"))
}

unsafe fn run_single_json_with_limit<F>(ptr: *const u8, len: usize, max_bytes: usize, f: F) -> i32
where
    F: FnOnce(&str) -> Result<String, String>,
{
    if len > max_bytes {
        set_last_result(
            format!("WASM_INPUT_TOO_LARGE: payload exceeds {max_bytes} byte limit").into_bytes(),
        );
        return 1;
    }
    match read_utf8(ptr, len).and_then(f) {
        Ok(out) => {
            set_last_result(out.into_bytes());
            0
        }
        Err(err) => {
            set_last_result(err.into_bytes());
            1
        }
    }
}

unsafe fn run_single_json<F>(ptr: *const u8, len: usize, f: F) -> i32
where
    F: FnOnce(&str) -> Result<String, String>,
{
    run_single_json_with_limit(ptr, len, MAX_WASM_INPUT_BYTES, f)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_graph_digest(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, compute_graph_digest_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn lk_wasm_graph_digest(ptr: *const u8, len: usize) -> i32 {
    sw_wasm_graph_digest(ptr, len)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_parse_column(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, parse_column_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_policy_eval(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, evaluate_policy_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_receipt_verify(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, verify_receipt_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_workflow_verify(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, verify_workflow_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_bind(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, |s| {
        dispatch_adapter_bounded::<BindingReportRequest, _, _>(s, build_binding_report)
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_dbt_analyze(ptr: *const u8, len: usize) -> i32 {
    run_single_json_with_limit(ptr, len, MAX_WASM_DBT_INPUT_BYTES, |s| {
        dispatch_adapter_with_limit::<DbtProjectAnalysisRequest, _, _>(
            s,
            MAX_WASM_DBT_INPUT_BYTES,
            analyze_dbt_project,
        )
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_dbt_diff(ptr: *const u8, len: usize) -> i32 {
    run_single_json_with_limit(ptr, len, MAX_WASM_DBT_INPUT_BYTES, |s| {
        dispatch_adapter_with_limit::<DbtDiffRequest, _, _>(s, MAX_WASM_DBT_INPUT_BYTES, |r| {
            Ok(diff_dbt_snapshots(&r.base, &r.head))
        })
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_dbt_impact(ptr: *const u8, len: usize) -> i32 {
    run_single_json_with_limit(ptr, len, MAX_WASM_DBT_INPUT_BYTES, |s| {
        dispatch_adapter_with_limit::<DbtImpactRequest, _, _>(
            s,
            MAX_WASM_DBT_INPUT_BYTES,
            impact_dbt_node,
        )
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_dbt_seal(ptr: *const u8, len: usize) -> i32 {
    run_single_json_with_limit(ptr, len, MAX_WASM_DBT_INPUT_BYTES, |s| {
        dispatch_adapter_with_limit::<DbtProjectSnapshot, _, _>(
            s,
            MAX_WASM_DBT_INPUT_BYTES,
            seal_dbt_snapshot,
        )
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_omop_profile(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, |s| {
        dispatch_adapter_bounded::<OmopProfileRequest, _, _>(s, profile_omop_lineage)
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_mapping_impact(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, |s| {
        dispatch_adapter_bounded::<MappingImpactRequest, _, _>(s, analyze_mapping_impact)
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_robot_impact(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, |s| {
        dispatch_adapter_bounded::<RobotImpactQuery, _, _>(s, query_robot_impact)
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_interop_verify(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, |s| {
        dispatch_adapter_bounded::<EntitlementVerifyRequest, _, _>(s, verify_local_entitlement)
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_query_facts(ptr: *const u8, len: usize) -> i32 {
    use sqlward_adapter_polyglot::query_review::{query_facts, QueryRequest};
    run_single_json(ptr, len, |s| {
        dispatch_adapter_bounded::<QueryRequest, _, _>(s, query_facts)
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_context_retrieve(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, |s| {
        dispatch_adapter_bounded::<SemanticContextRequest, _, _>(s, retrieve_semantic_context)
    })
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_prepare_policy(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, prepare_policy_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_policy_eval_prepared(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, evaluate_policy_prepared_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_evict_policy(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, evict_policy_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_prepare_semantic_snapshot(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, prepare_semantic_snapshot_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_compile_semantic_query(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, compile_semantic_query_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_evict_semantic_snapshot(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, evict_semantic_snapshot_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_validate_typed_catalog(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, validate_typed_catalog_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_validate_decoupled_mapping(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, validate_decoupled_mapping_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_lower_relational_plan(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, lower_relational_plan_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_import_apache_ossie(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, import_apache_ossie_bounded)
}

/// # Safety
/// `ptr` must point to `len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_retrieve_semantic_context(ptr: *const u8, len: usize) -> i32 {
    run_single_json(ptr, len, retrieve_semantic_context_bounded)
}

/// # Safety
/// Pointers must address valid byte slices in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_impact_downstream(
    edges_ptr: *const u8,
    edges_len: usize,
    tbl_ptr: *const u8,
    tbl_len: usize,
    col_ptr: *const u8,
    col_len: usize,
) -> i32 {
    if edges_len > MAX_WASM_INPUT_BYTES {
        set_last_result(b"WASM_INPUT_TOO_LARGE: edges_json exceeds 1 MiB limit".to_vec());
        return 1;
    }
    let res = (|| {
        let edges = read_utf8(edges_ptr, edges_len)?;
        let tbl = read_utf8(tbl_ptr, tbl_len)?;
        let col = read_utf8(col_ptr, col_len)?;
        compute_impact_downstream_bounded(edges, tbl, col)
    })();
    match res {
        Ok(json) => {
            set_last_result(json.into_bytes());
            0
        }
        Err(err) => {
            set_last_result(err.into_bytes());
            1
        }
    }
}

/// # Safety
/// Pointers must address valid byte slices in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn lk_wasm_impact_downstream(
    edges_ptr: *const u8,
    edges_len: usize,
    tbl_ptr: *const u8,
    tbl_len: usize,
    col_ptr: *const u8,
    col_len: usize,
) -> i32 {
    sw_wasm_impact_downstream(edges_ptr, edges_len, tbl_ptr, tbl_len, col_ptr, col_len)
}

/// # Safety
/// Pointers must address valid byte slices in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sw_wasm_impact_upstream(
    edges_ptr: *const u8,
    edges_len: usize,
    tbl_ptr: *const u8,
    tbl_len: usize,
    col_ptr: *const u8,
    col_len: usize,
) -> i32 {
    if edges_len > MAX_WASM_INPUT_BYTES {
        set_last_result(b"WASM_INPUT_TOO_LARGE: edges_json exceeds 1 MiB limit".to_vec());
        return 1;
    }
    let res = (|| {
        let edges = read_utf8(edges_ptr, edges_len)?;
        let tbl = read_utf8(tbl_ptr, tbl_len)?;
        let col = read_utf8(col_ptr, col_len)?;
        compute_impact_upstream_bounded(edges, tbl, col)
    })();
    match res {
        Ok(json) => {
            set_last_result(json.into_bytes());
            0
        }
        Err(err) => {
            set_last_result(err.into_bytes());
            1
        }
    }
}

/// # Safety
/// Pointers must address valid byte slices in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn lk_wasm_impact_upstream(
    edges_ptr: *const u8,
    edges_len: usize,
    tbl_ptr: *const u8,
    tbl_len: usize,
    col_ptr: *const u8,
    col_len: usize,
) -> i32 {
    sw_wasm_impact_upstream(edges_ptr, edges_len, tbl_ptr, tbl_len, col_ptr, col_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_sql_parse_policy_and_bounds() {
        let edges = vec![ColumnEdge {
            source_table: "a.t".into(),
            source_column: "x".into(),
            target_table: "b.t".into(),
            target_column: "y".into(),
            dependency_type: sqlward_ir::DependencyType::Direct,
            relation: "COPY".into(),
            transform_expr: None,
            masking_applied: false,
            source_table_as_written: None,
            target_table_as_written: None,
        }];
        let json = serde_json::to_string(&edges).unwrap();
        let d = compute_graph_digest_bounded(&json).unwrap();
        assert_eq!(d.len(), 64);

        // Full SQL parse inside WASM crate
        let parsed_raw = parse_column_bounded(
            &json!({
                "dialect": "postgres",
                "sql": "INSERT INTO dws.orders (id) SELECT id FROM ods.orders"
            })
            .to_string(),
        )
        .unwrap();
        let parsed: Value = serde_json::from_str(&parsed_raw).unwrap();
        assert_eq!(parsed["status"], "OK");
        assert_eq!(parsed["promoted"], true);
        assert_eq!(
            parsed["statements"][0]["edges"].as_array().unwrap().len(),
            1
        );

        // Policy eval inside WASM crate
        let pol_raw = evaluate_policy_bounded(
            &json!({
                "dialect": "postgres",
                "sql": "DELETE FROM ods.orders",
                "snapshot": {
                    "policyId": "pol-wasm",
                    "policyVersion": "1.0.0",
                    "profile": "read-only",
                    "relations": {"ods.orders": {"kind": "table", "sensitivityLabels": []}}
                }
            })
            .to_string(),
        )
        .unwrap();
        let pol: Value = serde_json::from_str(&pol_raw).unwrap();
        assert_eq!(pol["decision"], "DENY");

        // Oversized input rejected fail-closed
        let huge = "x".repeat(MAX_WASM_INPUT_BYTES + 16);
        let err = compute_graph_digest_bounded(&huge).unwrap_err();
        assert!(err.contains("WASM_INPUT_TOO_LARGE"));
    }
}
