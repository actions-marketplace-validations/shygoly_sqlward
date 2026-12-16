//! AST-level expression hygiene using `polyglot-sql`:
//! - Fail-fast expression parsing & column binding at snapshot preparation time.
//! - Automatic table-alias qualification for every bare column inside `expressionSql`.
//! - Parenthesized `CASE` generation for `valueNormalization`.
//! - `customViewSql` CTE output-column & transitive physical column lineage extraction.

use crate::types::{PhysicalSchema, SemanticDiagnostic};
use polyglot_sql::expressions::Identifier;
use polyglot_sql::traversal::{transform_all, ExpressionWalk};
use polyglot_sql::{generate, parse, DialectType, Expression};
use serde_json::json;
use sqlward_adapter_polyglot::{extract_statement_column_deps, ColumnAclCatalog};
use std::collections::{BTreeMap, BTreeSet};

pub fn polyglot_dialect(dialect: &str) -> Result<DialectType, String> {
    match dialect.trim().to_ascii_lowercase().as_str() {
        "postgres" | "postgresql" | "pg" => Ok(DialectType::PostgreSQL),
        "duckdb" => Ok(DialectType::DuckDB),
        "mysql" => Ok(DialectType::MySQL),
        other => Err(format!("unsupported semantic compiler dialect: {other}")),
    }
}

/// Parse `expressionSql` as `SELECT (<expr_sql>) FROM <source_table>` and return the inner
/// `Expression` AST (unwrapping the outer `Paren` we injected).
pub fn parse_expression_ast(
    expr_sql: &str,
    source_table: &str,
    dialect: &str,
) -> Result<Expression, String> {
    let dt = polyglot_dialect(dialect)?;
    let wrapped = format!("SELECT ({expr_sql}) FROM {source_table}");
    let stmts = parse(&wrapped, dt).map_err(|e| format!("failed to parse expressionSql: {e}"))?;
    let Some(Expression::Select(sel)) = stmts.into_iter().next() else {
        return Err("expressionSql did not parse into a SELECT projection".into());
    };
    let Some(first_proj) = sel.expressions.into_iter().next() else {
        return Err("expressionSql produced empty projection".into());
    };
    Ok(unwrap_outer_paren(first_proj))
}

fn unwrap_outer_paren(expr: Expression) -> Expression {
    match expr {
        Expression::Paren(p) => p.this,
        other => other,
    }
}

/// Validate `expressionSql` against the bound logical table's valid column set.
/// Returns the deduplicated list of referenced column names (lowercased) on success,
/// or `UNKNOWN_COLUMN_IN_EXPRESSION` / `INVALID_EXPRESSION_SQL` diagnostics on failure.
pub fn validate_expression_columns(
    object_code: &str,
    table_display_name: &str,
    expr_sql: &str,
    valid_columns: &BTreeSet<String>,
    dialect: &str,
    _allowed_functions: &BTreeSet<String>,
) -> Result<Vec<String>, Vec<SemanticDiagnostic>> {
    let ast = match parse_expression_ast(expr_sql, "src_table", dialect) {
        Ok(ast) => ast,
        Err(msg) => {
            return Err(vec![SemanticDiagnostic::error(
                "INVALID_EXPRESSION_SQL",
                format!("object `{object_code}` has invalid expressionSql: {msg}"),
            )
            .with_object(object_code)]);
        }
    };

    let mut referenced = BTreeSet::new();
    let mut diagnostics = Vec::new();

    for node in ast.dfs() {
        if let Expression::Column(col) = node {
            let col_name = col.name.name.trim();
            if col_name.is_empty() || col_name == "*" {
                continue;
            }
            let norm = col_name.to_ascii_lowercase();
            if !valid_columns.contains(&norm) {
                diagnostics.push(
                    SemanticDiagnostic::error(
                        "UNKNOWN_COLUMN_IN_EXPRESSION",
                        format!(
                            "Column `{col_name}` in expressionSql for object `{object_code}` does not exist in table `{table_display_name}`"
                        ),
                    )
                    .with_object(object_code)
                    .with_suggestions(valid_columns.iter().cloned().collect())
                    .with_details(json!({
                        "objectCode": object_code,
                        "table": table_display_name,
                        "column": col_name,
                    })),
                );
            } else {
                referenced.insert(norm);
            }
        }
    }

    if !diagnostics.is_empty() {
        return Err(diagnostics);
    }

    Ok(referenced.into_iter().collect())
}

/// Qualify every bare `Expression::Column` node inside `expr_sql` with `table_alias` via AST
/// transformation (`transform_all`) and emit dialect-valid SQL via `polyglot_sql::generate`.
pub fn qualify_expression_ast(
    expr_sql: &str,
    table_alias: &str,
    dialect: &str,
) -> Result<String, String> {
    let dt = polyglot_dialect(dialect)?;
    let ast = parse_expression_ast(expr_sql, "src_table", dialect)?;
    let alias_owned = table_alias.to_string();

    let rewritten = transform_all(ast, &|node| match node {
        Expression::Column(mut col) => {
            if col.table.is_none() && col.name.name != "*" {
                col.table = Some(Identifier::new(alias_owned.clone()));
            }
            Ok(Expression::Column(col))
        }
        other => Ok(other),
    })
    .map_err(|e| format!("failed to qualify expression AST: {e}"))?;

    generate(&rewritten, dt).map_err(|e| format!("failed to generate expression SQL: {e}"))
}

/// Escape a SQL single-quoted string literal safely.
pub fn sql_string_literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Wrap a qualified expression in a parenthesized `CASE ((<expr>)) WHEN ... ELSE <expr> END`
/// preserving operator precedence even when `<expr>` is a complex function or arithmetic expression.
pub fn wrap_value_normalization(
    qualified_expr_sql: &str,
    rules: &BTreeMap<String, String>,
) -> String {
    if rules.is_empty() {
        return qualified_expr_sql.to_string();
    }
    let mut parts = Vec::with_capacity(rules.len());
    for (raw, normalized) in rules {
        parts.push(format!(
            "WHEN {} THEN {}",
            sql_string_literal(raw),
            sql_string_literal(normalized)
        ));
    }
    format!(
        "CASE (({qualified_expr_sql})) {} ELSE {qualified_expr_sql} END",
        parts.join(" ")
    )
}

#[derive(Debug, Clone)]
pub struct ParsedCustomView {
    pub output_columns: BTreeSet<String>,
    pub physical_columns: BTreeSet<String>,
    pub physical_tables: BTreeSet<String>,
}

/// Parse a `LogicalTable.customViewSql` statement, extract its projected output column names
/// and transitive physical column dependencies against `PhysicalSchema`.
///
/// Fails closed with `CUSTOM_VIEW_LINEAGE_INCOMPLETE` when wildcards (`SELECT *`,
/// `SELECT * EXCLUDE/EXCEPT/REPLACE`) or `UNION`/`INTERSECT` branches reference relations
/// absent from `physical_schema`.
pub fn parse_custom_view_sql(
    logical_table_id: &str,
    view_sql: &str,
    physical_schema: &PhysicalSchema,
    dialect: &str,
    default_catalog: Option<&str>,
    default_schema: Option<&str>,
) -> Result<ParsedCustomView, Vec<SemanticDiagnostic>> {
    let dt = match polyglot_dialect(dialect) {
        Ok(dt) => dt,
        Err(msg) => {
            return Err(vec![SemanticDiagnostic::error("UNSUPPORTED_DIALECT", msg)]);
        }
    };

    let stmts = match parse(view_sql, dt) {
        Ok(s) if !s.is_empty() => s,
        Ok(_) => {
            return Err(vec![SemanticDiagnostic::error(
                "INVALID_CUSTOM_VIEW_SQL",
                format!("customViewSql for `{logical_table_id}` is empty"),
            )]);
        }
        Err(e) => {
            return Err(vec![SemanticDiagnostic::error(
                "INVALID_CUSTOM_VIEW_SQL",
                format!("failed to parse customViewSql for `{logical_table_id}`: {e}"),
            )]);
        }
    };

    let stmt = &stmts[0];
    let mut catalog = ColumnAclCatalog::default();
    for (tbl, cols) in physical_schema {
        let lower = tbl.to_ascii_lowercase();
        catalog.table_columns.insert(lower.clone(), cols.clone());
        // If default_schema/default_catalog matches prefix, also index canonical key
        if let Some(ds) = default_schema {
            let prefix = format!("{}.", ds.to_ascii_lowercase());
            if !lower.contains('.') {
                catalog
                    .table_columns
                    .insert(format!("{prefix}{lower}"), cols.clone());
            }
        }
    }
    catalog.build_index();

    let deps = extract_statement_column_deps(stmt, dialect, default_schema, &catalog);
    let mut physical_columns = BTreeSet::new();
    let mut physical_tables = BTreeSet::new();
    for cref in &deps.column_refs {
        let rel = cref.relation.to_ascii_lowercase();
        let col = cref.column.to_ascii_lowercase();
        physical_tables.insert(rel.clone());
        physical_columns.insert(format!("{rel}.{col}"));
    }

    let mut output_columns = BTreeSet::new();
    let mut incomplete_reasons: Vec<String> = Vec::new();
    collect_select_output_columns(
        stmt,
        physical_schema,
        default_catalog,
        default_schema,
        &mut output_columns,
        &mut incomplete_reasons,
    );

    if deps.unresolved_column && incomplete_reasons.is_empty() {
        // Check if any referenced wildcard or set-operation branch could not be resolved against schema
        if has_wildcard_or_set_op(stmt) {
            incomplete_reasons.push(format!(
                "customViewSql for `{logical_table_id}` contains unbound wildcard or set-operation column references absent from PhysicalSchema"
            ));
        }
    }

    if !incomplete_reasons.is_empty() {
        return Err(incomplete_reasons
            .into_iter()
            .map(|msg| SemanticDiagnostic::error("CUSTOM_VIEW_LINEAGE_INCOMPLETE", msg))
            .collect());
    }

    Ok(ParsedCustomView {
        output_columns,
        physical_columns,
        physical_tables,
    })
}

fn has_wildcard_or_set_op(expr: &Expression) -> bool {
    for node in expr.dfs() {
        match node {
            Expression::Star(_) | Expression::Union(_) | Expression::Intersect(_) => return true,
            Expression::Column(c) if c.name.name == "*" => return true,
            _ => {}
        }
    }
    false
}

fn resolve_table_cols_in_schema<'a>(
    raw_key: &str,
    physical_schema: &'a PhysicalSchema,
    default_catalog: Option<&str>,
    default_schema: Option<&str>,
) -> Option<&'a Vec<String>> {
    let lower = raw_key.to_ascii_lowercase();
    if let Some(cols) = physical_schema
        .iter()
        .find(|(k, _)| k.to_ascii_lowercase() == lower)
        .map(|(_, v)| v)
    {
        return Some(cols);
    }
    if !lower.contains('.') {
        if let Some(ds) = default_schema {
            let with_schema = format!("{}.{}", ds.to_ascii_lowercase(), lower);
            if let Some(cols) = physical_schema
                .iter()
                .find(|(k, _)| k.to_ascii_lowercase() == with_schema)
                .map(|(_, v)| v)
            {
                return Some(cols);
            }
            if let Some(dc) = default_catalog {
                let with_cat = format!(
                    "{}.{}.{}",
                    dc.to_ascii_lowercase(),
                    ds.to_ascii_lowercase(),
                    lower
                );
                if let Some(cols) = physical_schema
                    .iter()
                    .find(|(k, _)| k.to_ascii_lowercase() == with_cat)
                    .map(|(_, v)| v)
                {
                    return Some(cols);
                }
            }
        }
    }
    None
}

fn table_expr_key(expr: &Expression) -> Option<String> {
    if let Expression::Table(t) = expr {
        let mut parts = Vec::new();
        if let Some(cat) = &t.catalog {
            parts.push(cat.name.to_ascii_lowercase());
        }
        if let Some(sch) = &t.schema {
            parts.push(sch.name.to_ascii_lowercase());
        }
        parts.push(t.name.name.to_ascii_lowercase());
        return Some(parts.join("."));
    }
    None
}

fn collect_select_output_columns(
    expr: &Expression,
    physical_schema: &PhysicalSchema,
    default_catalog: Option<&str>,
    default_schema: Option<&str>,
    out: &mut BTreeSet<String>,
    incomplete_reasons: &mut Vec<String>,
) {
    match expr {
        Expression::Select(sel) => {
            let mut from_tables: Vec<&Expression> = Vec::new();
            if let Some(from) = &sel.from {
                for tbl_expr in &from.expressions {
                    from_tables.push(tbl_expr);
                }
            }
            for join in &sel.joins {
                from_tables.push(&join.this);
            }
            for proj in &sel.expressions {
                match proj {
                    Expression::Alias(a) => {
                        out.insert(a.alias.name.to_ascii_lowercase());
                    }
                    Expression::Column(c) => {
                        if c.name.name == "*" {
                            collect_wildcard_columns(
                                &from_tables,
                                None,
                                &BTreeSet::new(),
                                physical_schema,
                                default_catalog,
                                default_schema,
                                out,
                                incomplete_reasons,
                            );
                        } else {
                            out.insert(c.name.name.to_ascii_lowercase());
                        }
                    }
                    Expression::Star(star) => {
                        let except_set: BTreeSet<String> = star
                            .except
                            .as_ref()
                            .map(|v| v.iter().map(|id| id.name.to_ascii_lowercase()).collect())
                            .unwrap_or_default();
                        let table_qual = star.table.as_ref().map(|t| t.name.to_ascii_lowercase());
                        collect_wildcard_columns(
                            &from_tables,
                            table_qual.as_deref(),
                            &except_set,
                            physical_schema,
                            default_catalog,
                            default_schema,
                            out,
                            incomplete_reasons,
                        );
                    }
                    _ => {}
                }
            }
        }
        Expression::Union(u) => {
            collect_select_output_columns(
                &u.left,
                physical_schema,
                default_catalog,
                default_schema,
                out,
                incomplete_reasons,
            );
            // Validate right branch schema grounding as well
            let mut right_out = BTreeSet::new();
            collect_select_output_columns(
                &u.right,
                physical_schema,
                default_catalog,
                default_schema,
                &mut right_out,
                incomplete_reasons,
            );
            verify_branch_tables_known(
                &u.left,
                physical_schema,
                default_catalog,
                default_schema,
                incomplete_reasons,
            );
            verify_branch_tables_known(
                &u.right,
                physical_schema,
                default_catalog,
                default_schema,
                incomplete_reasons,
            );
        }
        Expression::Intersect(inter) => {
            collect_select_output_columns(
                &inter.left,
                physical_schema,
                default_catalog,
                default_schema,
                out,
                incomplete_reasons,
            );
            let mut right_out = BTreeSet::new();
            collect_select_output_columns(
                &inter.right,
                physical_schema,
                default_catalog,
                default_schema,
                &mut right_out,
                incomplete_reasons,
            );
            verify_branch_tables_known(
                &inter.left,
                physical_schema,
                default_catalog,
                default_schema,
                incomplete_reasons,
            );
            verify_branch_tables_known(
                &inter.right,
                physical_schema,
                default_catalog,
                default_schema,
                incomplete_reasons,
            );
        }
        Expression::Subquery(sq) => {
            collect_select_output_columns(
                &sq.this,
                physical_schema,
                default_catalog,
                default_schema,
                out,
                incomplete_reasons,
            );
        }
        _ => {}
    }
}

fn verify_branch_tables_known(
    expr: &Expression,
    physical_schema: &PhysicalSchema,
    default_catalog: Option<&str>,
    default_schema: Option<&str>,
    incomplete_reasons: &mut Vec<String>,
) {
    if let Expression::Select(sel) = expr {
        if let Some(from) = &sel.from {
            for tbl in &from.expressions {
                if let Some(key) = table_expr_key(tbl) {
                    if resolve_table_cols_in_schema(
                        &key,
                        physical_schema,
                        default_catalog,
                        default_schema,
                    )
                    .is_none()
                    {
                        incomplete_reasons.push(format!(
                            "customViewSql set-operation branch references unknown relation `{key}` absent from PhysicalSchema"
                        ));
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_wildcard_columns(
    from_tables: &[&Expression],
    table_qual: Option<&str>,
    except_set: &BTreeSet<String>,
    physical_schema: &PhysicalSchema,
    default_catalog: Option<&str>,
    default_schema: Option<&str>,
    out: &mut BTreeSet<String>,
    incomplete_reasons: &mut Vec<String>,
) {
    if from_tables.is_empty() {
        incomplete_reasons.push("customViewSql contains SELECT * with no FROM relation".into());
        return;
    }
    let mut matched_any = false;
    for tbl_expr in from_tables {
        if let Expression::Table(t) = tbl_expr {
            let alias = t.alias.as_ref().map(|a| a.name.to_ascii_lowercase());
            let name = t.name.name.to_ascii_lowercase();
            if let Some(q) = table_qual {
                if alias.as_deref() != Some(q) && name != q {
                    continue;
                }
            }
            matched_any = true;
            if let Some(key) = table_expr_key(tbl_expr) {
                match resolve_table_cols_in_schema(
                    &key,
                    physical_schema,
                    default_catalog,
                    default_schema,
                ) {
                    Some(cols) => {
                        for c in cols {
                            let lower = c.to_ascii_lowercase();
                            if !except_set.contains(&lower) {
                                out.insert(lower);
                            }
                        }
                    }
                    None => {
                        incomplete_reasons.push(format!(
                            "customViewSql expands wildcard over relation `{key}` which is absent from PhysicalSchema"
                        ));
                    }
                }
            }
        }
    }
    if !matched_any {
        incomplete_reasons.push(format!(
            "customViewSql wildcard qualifier `{}` could not be resolved to any FROM relation",
            table_qual.unwrap_or("*")
        ));
    }
}
