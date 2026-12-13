//! Polyglot-sql AST → SqlWard IR / lineage adapter.
//!
//! Uses pinned `polyglot-sql` 0.14.4. Never silently falls back. Production
//! promotion remains blocked until differential acceptance + owner approval.

pub mod column_deps;
mod insert_lineage;
pub mod policy_facts;
pub mod query_review;

pub use column_deps::{extract_statement_column_deps, ColumnAclCatalog, ColumnDepExtraction};
pub use policy_facts::{
    extract_policy_facts, extract_policy_facts_with_catalog, has_dynamic_template_markers,
    ExtractedPolicyFacts,
};
pub use sqlward_binding::{fold_ident, identifier_policy, normalize_dialect};

use polyglot_sql::traversal::{ExpressionWalk, TreeContext};
use polyglot_sql::{parse, DialectType, Expression};
use sqlward_ir::{IrDocument, IrStatement, UnsupportedNode};
use sqlward_lineage::ExpectedEdge;
use thiserror::Error;

pub const ADAPTER_VERSION: &str = "0.6.1";
pub const UPSTREAM_PIN: &str = "polyglot-sql@0.14.4";
pub const MAX_DEFAULT_SQL_BYTES: usize = 2_000_000;
pub const MAX_DEFAULT_AST_NODES: usize = 50_000;
pub const MAX_DEFAULT_AST_DEPTH: usize = 128;

#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("unsupported dialect: {0}")]
    UnsupportedDialect(String),
    #[error("parse failed: {0}")]
    Parse(String),
    #[error("unsupported statement shape: {0}")]
    Unsupported(String),
}

pub fn dialect_type(name: &str) -> Result<DialectType, AdapterError> {
    let d = normalize_dialect(name)
        .ok_or_else(|| AdapterError::UnsupportedDialect(name.to_string()))?;
    Ok(match d {
        "postgres" => DialectType::PostgreSQL,
        "duckdb" => DialectType::DuckDB,
        "mysql" => DialectType::MySQL,
        "oracle" => DialectType::Oracle,
        "tsql" => DialectType::TSQL,
        "hive" => DialectType::Hive,
        "spark" => DialectType::Spark,
        "doris" => DialectType::Doris,
        "starrocks" => DialectType::StarRocks,
        other => return Err(AdapterError::UnsupportedDialect(other.to_string())),
    })
}

/// Legacy stub retained for explicit NOT_PROMOTED probes.
pub fn adapt_sql_stub(dialect: &str, _sql_fingerprint: &str) -> Result<IrDocument, AdapterError> {
    Ok(IrDocument::new(
        dialect,
        vec![IrStatement::Unsupported(UnsupportedNode {
            reason_code: "ADAPTER_STUB".into(),
            message: format!(
                "explicit stub probe ({ADAPTER_VERSION}, pin {UPSTREAM_PIN}); not promoted"
            ),
            source_span: None,
            upstream_node_kind: None,
        })],
    ))
}

fn lexical_nesting_depth(sql: &str) -> usize {
    let mut depth = 0usize;
    let mut max_depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_escape = false;
    for ch in sql.chars() {
        if in_single {
            if ch == '\'' && !prev_escape {
                in_single = false;
            }
            prev_escape = ch == '\\' && !prev_escape;
            continue;
        }
        if in_double {
            if ch == '"' && !prev_escape {
                in_double = false;
            }
            prev_escape = ch == '\\' && !prev_escape;
            continue;
        }
        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            '(' => {
                depth += 1;
                if depth > max_depth {
                    max_depth = depth;
                }
            }
            ')' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    max_depth
}

pub fn ast_max_depth(expr: &Expression) -> usize {
    let ctx = TreeContext::build(expr);
    let count = expr.count(|_| true);
    let mut max_d = 0usize;
    for id in 0..count {
        let d = ctx.depth_of(id);
        if d > max_d {
            max_d = d;
        }
    }
    max_d
}

fn is_invalid_top_level_fragment(expr: &Expression) -> bool {
    matches!(
        expr,
        Expression::Command(_)
            | Expression::Column(_)
            | Expression::Identifier(_)
            | Expression::Literal(_)
            | Expression::Var(_)
            | Expression::Placeholder(_)
    )
}

pub fn parse_expressions_bounded(
    sql: &str,
    dialect: &str,
    max_bytes: usize,
    max_ast_nodes: usize,
    max_ast_depth: usize,
) -> Result<Vec<Expression>, AdapterError> {
    let dt = dialect_type(dialect)?;
    if sql.len() > max_bytes {
        return Err(AdapterError::Parse(
            "input exceeds configured SQL byte limit".into(),
        ));
    }
    if sql.trim().is_empty() {
        return Err(AdapterError::Parse("empty SQL input".into()));
    }
    if lexical_nesting_depth(sql) > max_ast_depth {
        return Err(AdapterError::Parse(
            "input exceeds configured nesting depth limit".into(),
        ));
    }
    let exprs = parse(sql, dt).map_err(|e| AdapterError::Parse(sanitize_err(&e.to_string())))?;
    if exprs.is_empty() {
        return Err(AdapterError::Parse("empty statement list".into()));
    }
    let mut total_nodes = 0usize;
    for expr in &exprs {
        if is_invalid_top_level_fragment(expr) {
            return Err(AdapterError::Parse(
                "unrecognized or malformed SQL statement syntax".into(),
            ));
        }
        let n = expr.count(|_| true);
        total_nodes = total_nodes.saturating_add(n);
        if total_nodes > max_ast_nodes {
            return Err(AdapterError::Parse(
                "parsed AST exceeds configured node limit".into(),
            ));
        }
        if ast_max_depth(expr) > max_ast_depth {
            return Err(AdapterError::Parse(
                "parsed AST exceeds configured depth limit".into(),
            ));
        }
    }
    Ok(exprs)
}

pub fn parse_expressions(sql: &str, dialect: &str) -> Result<Vec<Expression>, AdapterError> {
    parse_expressions_bounded(
        sql,
        dialect,
        MAX_DEFAULT_SQL_BYTES,
        MAX_DEFAULT_AST_NODES,
        MAX_DEFAULT_AST_DEPTH,
    )
}

fn sanitize_err(msg: &str) -> String {
    // Never retain long raw SQL snippets in error surfaces.
    let trimmed = if msg.len() > 240 {
        format!("{}…", &msg[..240])
    } else {
        msg.to_string()
    };
    trimmed.replace('\n', " ")
}

pub use insert_lineage::{
    analyze_create_table_with_options, analyze_create_view_with_options, analyze_insert_lineage,
    analyze_insert_lineage_with_catalog, analyze_insert_lineage_with_options, AnalyzeOptions,
    CatalogMap, InsertLineageResult,
};

#[derive(Debug, Clone)]
pub struct AnalyzeResult {
    pub dialect: String,
    pub edges: Vec<sqlward_ir::ColumnEdge>,
    pub notes: Vec<String>,
    pub ir: IrDocument,
}

/// Analyze SQL into IR + lineage edges for supported statement shapes.
pub fn analyze_sql(sql: &str, dialect: &str) -> Result<AnalyzeResult, AdapterError> {
    analyze_sql_with_options(sql, dialect, AnalyzeOptions::default())
}

pub fn analyze_sql_with_catalog(
    sql: &str,
    dialect: &str,
    catalog: Option<&CatalogMap>,
) -> Result<AnalyzeResult, AdapterError> {
    analyze_sql_with_options(
        sql,
        dialect,
        AnalyzeOptions {
            catalog,
            default_schema: None,
            case_sensitive_relations: None,
        },
    )
}

pub fn analyze_sql_with_options(
    sql: &str,
    dialect: &str,
    opts: AnalyzeOptions<'_>,
) -> Result<AnalyzeResult, AdapterError> {
    let exprs = parse_expressions(sql, dialect)?;
    if exprs.is_empty() {
        return Err(AdapterError::Unsupported("empty_parse".into()));
    }
    let mut all_edges = Vec::new();
    let mut notes = Vec::new();
    let mut statements = Vec::new();
    for expr in &exprs {
        match expr {
            Expression::Insert(_) => {
                let r = analyze_insert_lineage_with_options(expr, dialect, opts)?;
                all_edges.extend(r.edges);
                notes.extend(r.notes);
                statements.push(r.ir_statement);
            }
            Expression::CreateView(_) => {
                let r = analyze_create_view_with_options(expr, dialect, opts)?;
                all_edges.extend(r.edges);
                notes.extend(r.notes);
                statements.push(r.ir_statement);
            }
            Expression::CreateTable(_) => {
                let r = analyze_create_table_with_options(expr, dialect, opts)?;
                all_edges.extend(r.edges);
                notes.extend(r.notes);
                statements.push(r.ir_statement);
            }
            Expression::Select(_)
            | Expression::Union(_)
            | Expression::Intersect(_)
            | Expression::Except(_) => {
                notes.push("NO_LINEAGE".into());
                statements.push(IrStatement::Unsupported(UnsupportedNode {
                    reason_code: "NO_LINEAGE".into(),
                    message: "standalone SELECT/set-operation produces no column lineage edges"
                        .into(),
                    source_span: None,
                    upstream_node_kind: Some("Select".into()),
                }));
            }
            Expression::Update(_) | Expression::Delete(_) | Expression::Merge(_) => {
                let kind = match expr {
                    Expression::Update(_) => "Update",
                    Expression::Delete(_) => "Delete",
                    Expression::Merge(_) => "Merge",
                    _ => "Other",
                };
                notes.push("UNSUPPORTED_STATEMENT".into());
                statements.push(IrStatement::Unsupported(UnsupportedNode {
                    reason_code: "UNSUPPORTED_STATEMENT".into(),
                    message: format!("statement kind not supported for lineage: {kind}"),
                    source_span: None,
                    upstream_node_kind: Some(kind.into()),
                }));
            }
            other => {
                let kind = match other {
                    Expression::Select(_) => "Select",
                    _ => "Other",
                };
                statements.push(IrStatement::Unsupported(UnsupportedNode {
                    reason_code: "UNSUPPORTED_STATEMENT".into(),
                    message: format!("statement kind not yet ported: {kind}"),
                    source_span: None,
                    upstream_node_kind: Some(kind.into()),
                }));
                notes.push("UNSUPPORTED_STATEMENT".into());
            }
        }
    }
    Ok(AnalyzeResult {
        dialect: dialect.to_string(),
        edges: all_edges,
        notes,
        ir: IrDocument::new(dialect, statements),
    })
}

pub fn expected_from_fixture_value(
    direct: &[serde_json::Value],
    indirect: &[serde_json::Value],
) -> (Vec<ExpectedEdge>, Vec<ExpectedEdge>) {
    let map = |v: &serde_json::Value| ExpectedEdge {
        source_table: v["sourceTable"].as_str().unwrap_or("").into(),
        source_column: v["sourceColumn"].as_str().unwrap_or("").into(),
        target_table: v["targetTable"].as_str().unwrap_or("").into(),
        target_column: v["targetColumn"].as_str().unwrap_or("").into(),
        relation: v["relation"].as_str().unwrap_or("").into(),
        masking_applied: v["maskingApplied"].as_bool().unwrap_or(false),
    };
    (
        direct.iter().map(map).collect(),
        indirect.iter().map(map).collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlward_lineage::compare_edges;

    fn with_large_stack<F, R>(f: F) -> R
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .name("polyglot-adapter-test".into())
            .spawn(f)
            .expect("spawn")
            .join()
            .expect("join")
    }

    #[test]
    fn stub_still_explicit() {
        let doc = adapt_sql_stub("postgres", "x").unwrap();
        assert!(matches!(doc.statements[0], IrStatement::Unsupported(_)));
    }

    #[test]
    fn tsql_brackets_parse() {
        with_large_stack(|| {
            let sql = "INSERT INTO [dws].[OrderFact] ([OrderId]) SELECT [o].[id] FROM [ods].[Orders] AS [o]";
            let exprs = parse_expressions(sql, "tsql").expect("tsql parse");
            assert!(matches!(exprs[0], Expression::Insert(_)));
        });
    }

    #[test]
    fn g01_parse_only() {
        with_large_stack(|| {
            let sql = "INSERT INTO dws.order_summary (user_id, total_amt) SELECT o.user_id, SUM(COALESCE(o.amount, 0)) FROM ods.orders o WHERE o.status = 'PAID' GROUP BY o.user_id";
            let exprs = parse_expressions(sql, "postgres").expect("parse");
            assert_eq!(exprs.len(), 1);
            assert!(matches!(exprs[0], Expression::Insert(_)));
        });
    }

    #[test]
    fn g01_insert_select_matches_phase1_direct_and_indirect() {
        with_large_stack(|| {
            let sql = "INSERT INTO dws.orders_daily (order_id, net_amount) \
                       SELECT o.id, o.amount - o.discount \
                       FROM ods.orders o WHERE o.status = 'PAID'";
            let mut catalog = CatalogMap::new();
            catalog.insert(
                "ods.orders".into(),
                vec![
                    "id".into(),
                    "amount".into(),
                    "discount".into(),
                    "status".into(),
                ],
            );
            let result =
                analyze_sql_with_catalog(sql, "postgres", Some(&catalog)).expect("analyze");
            let exp_d = vec![
                ExpectedEdge {
                    source_table: "ods.orders".into(),
                    source_column: "id".into(),
                    target_table: "dws.orders_daily".into(),
                    target_column: "order_id".into(),
                    relation: "COPY".into(),
                    masking_applied: false,
                },
                ExpectedEdge {
                    source_table: "ods.orders".into(),
                    source_column: "amount".into(),
                    target_table: "dws.orders_daily".into(),
                    target_column: "net_amount".into(),
                    relation: "TRANSFORM".into(),
                    masking_applied: false,
                },
                ExpectedEdge {
                    source_table: "ods.orders".into(),
                    source_column: "discount".into(),
                    target_table: "dws.orders_daily".into(),
                    target_column: "net_amount".into(),
                    relation: "TRANSFORM".into(),
                    masking_applied: false,
                },
            ];
            let exp_i = vec![
                ExpectedEdge {
                    source_table: "ods.orders".into(),
                    source_column: "status".into(),
                    target_table: "dws.orders_daily".into(),
                    target_column: "order_id".into(),
                    relation: "FILTER".into(),
                    masking_applied: false,
                },
                ExpectedEdge {
                    source_table: "ods.orders".into(),
                    source_column: "status".into(),
                    target_table: "dws.orders_daily".into(),
                    target_column: "net_amount".into(),
                    relation: "FILTER".into(),
                    masking_applied: false,
                },
            ];
            let report = compare_edges(&result.edges, &exp_d, &exp_i);
            assert!(
                report.is_match(),
                "synthetic golden mismatch missing={:?} unexpected={:?} notes={:?}",
                report.missing_in_actual,
                report.unexpected_in_actual,
                result.notes
            );
        });
    }
}
