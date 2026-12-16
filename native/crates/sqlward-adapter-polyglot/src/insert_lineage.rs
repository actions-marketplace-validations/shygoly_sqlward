//! INSERT / CREATE VIEW / CTAS lineage extraction against polyglot-sql AST.

#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use crate::AdapterError;
use polyglot_sql::expressions::{
    Column, CreateTable, CreateView, Identifier, Insert, Select, TableRef, With,
};
use polyglot_sql::traversal::{find_ancestor, ExpressionWalk};
use polyglot_sql::Expression;
use sqlward_binding::{
    display_ident, display_table, fold_ident, graph_ident, normalize_dialect, RelationBinding,
    ScopeEnv,
};
use sqlward_ir::{
    ColumnEdge, CreateTableAsStmt, CreateViewStmt, DependencyType, Ident, InsertStmt, IrStatement,
    QualifiedName, SelectStmt, TableRef as IrTableRef, UnsupportedNode,
};
use std::collections::{BTreeMap, BTreeSet};

pub type CatalogMap = BTreeMap<String, Vec<String>>;

/// Optional analysis context (catalog + default schema qualification).
#[derive(Debug, Clone, Copy, Default)]
pub struct AnalyzeOptions<'a> {
    pub catalog: Option<&'a CatalogMap>,
    pub default_schema: Option<&'a str>,
    /// Explicit case setting for setting-dependent dialects (mysql, tsql). When `Some`,
    /// edges carry as-written table names; when `None`, they are omitted and the result
    /// notes `CASE_SETTING_UNSPECIFIED`.
    pub case_sensitive_relations: Option<bool>,
}

/// Projection lineage through a derived table: output name → base sources.
/// Tuple: (table, column, masking_applied, transform).
type SubqueryCols = BTreeMap<String, Vec<(String, String, bool, bool)>>;

pub struct InsertLineageResult {
    pub edges: Vec<ColumnEdge>,
    pub notes: Vec<String>,
    pub ir_statement: IrStatement,
}

pub fn analyze_insert_lineage(
    expr: &Expression,
    dialect: &str,
) -> Result<InsertLineageResult, AdapterError> {
    analyze_insert_lineage_with_options(expr, dialect, AnalyzeOptions::default())
}

pub fn analyze_insert_lineage_with_catalog(
    expr: &Expression,
    dialect: &str,
    catalog: Option<&CatalogMap>,
) -> Result<InsertLineageResult, AdapterError> {
    analyze_insert_lineage_with_options(
        expr,
        dialect,
        AnalyzeOptions {
            catalog,
            default_schema: None,
            case_sensitive_relations: None,
        },
    )
}

pub fn analyze_insert_lineage_with_options(
    expr: &Expression,
    dialect: &str,
    opts: AnalyzeOptions<'_>,
) -> Result<InsertLineageResult, AdapterError> {
    let Expression::Insert(insert) = expr else {
        return Err(AdapterError::Unsupported("not_insert".into()));
    };
    extract_insert(insert, dialect, opts)
}

pub fn analyze_create_view_with_options(
    expr: &Expression,
    dialect: &str,
    opts: AnalyzeOptions<'_>,
) -> Result<InsertLineageResult, AdapterError> {
    let Expression::CreateView(view) = expr else {
        return Err(AdapterError::Unsupported("not_create_view".into()));
    };
    extract_create_view(view, dialect, opts)
}

pub fn analyze_create_table_with_options(
    expr: &Expression,
    dialect: &str,
    opts: AnalyzeOptions<'_>,
) -> Result<InsertLineageResult, AdapterError> {
    let Expression::CreateTable(ct) = expr else {
        return Err(AdapterError::Unsupported("not_create_table".into()));
    };
    extract_create_table(ct, dialect, opts)
}

fn extract_insert(
    insert: &Insert,
    dialect: &str,
    opts: AnalyzeOptions<'_>,
) -> Result<InsertLineageResult, AdapterError> {
    let mut notes = Vec::new();
    let target_raw = table_fqn_raw(&insert.table, dialect, opts.default_schema)?;
    let target = display_table(&target_raw, dialect, &BTreeSet::new());

    let mut target_cols: Vec<String> = insert
        .columns
        .iter()
        .filter_map(|c| graph_ident(&c.name, dialect, c.quoted).ok())
        .collect();

    if target_cols.is_empty() {
        if let Some(cols) = opts
            .catalog
            .and_then(|c| lookup_catalog(c, &target_raw, dialect))
        {
            target_cols = cols;
        } else {
            notes.push("positional_insert_without_target_columns".into());
            notes.push("TARGET_COLUMNS_UNKNOWN".into());
            // Do not invent target columns from SELECT aliases — that would false-PASS
            // inconclusive positional inserts (g19/g21).
            return Ok(empty_result(
                notes,
                "positional_or_star_insert",
                "INSERT without explicit columns and no catalog target columns",
            ));
        }
    }

    let Some(query) = insert.query.as_ref() else {
        notes.push("insert_without_query".into());
        return Ok(empty_result(
            notes,
            "insert_values_only",
            "INSERT without SELECT query",
        ));
    };

    let target_as_written = table_fqn_as_written(&insert.table, opts.default_schema);
    let (edges, mut more_notes, ambiguous) = select_into_target(
        query,
        insert.with.as_ref(),
        &target,
        &target_as_written,
        &target_cols,
        dialect,
        opts,
    )?;
    notes.append(&mut more_notes);

    if ambiguous {
        return Ok(InsertLineageResult {
            edges: vec![],
            notes,
            ir_statement: unsupported(
                "case_collision",
                "ambiguous identifier case without dialect context",
            ),
        });
    }

    let ir_statement = IrStatement::Insert(InsertStmt {
        target: fqn_to_qualified(&target),
        target_columns: target_cols
            .iter()
            .map(|c| Ident {
                name: c.clone(),
                quoted: false,
            })
            .collect(),
        source: Box::new(IrStatement::Select(SelectStmt {
            projections: vec![],
            from: vec![IrTableRef {
                name: fqn_to_qualified(
                    scope_first_table_hint(Some(query), dialect, opts)
                        .as_deref()
                        .unwrap_or("?"),
                ),
                alias: None,
            }],
            unknowns: vec![],
        })),
    });

    Ok(InsertLineageResult {
        edges,
        notes,
        ir_statement,
    })
}

fn extract_create_view(
    view: &CreateView,
    dialect: &str,
    opts: AnalyzeOptions<'_>,
) -> Result<InsertLineageResult, AdapterError> {
    let mut notes = Vec::new();
    let target_raw = table_fqn_raw(&view.name, dialect, opts.default_schema)?;
    let target = display_table(&target_raw, dialect, &BTreeSet::new());

    let mut target_cols: Vec<String> = view
        .columns
        .iter()
        .filter_map(|c| graph_ident(&c.name.name, dialect, c.name.quoted).ok())
        .collect();

    let selects = collect_selects(&view.query);
    if selects.is_empty() {
        notes.push("create_view_missing_select".into());
        return Ok(empty_result(
            notes,
            "missing_select",
            "CREATE VIEW query is not a SELECT",
        ));
    }
    if target_cols.is_empty() {
        target_cols = infer_projection_names(selects[0], dialect);
    }
    if target_cols.is_empty() {
        notes.push("TARGET_COLUMNS_UNKNOWN".into());
        return Ok(empty_result(
            notes,
            "view_columns_unknown",
            "CREATE VIEW without inferable target columns",
        ));
    }

    let target_as_written = table_fqn_as_written(&view.name, opts.default_schema);
    let (edges, mut more_notes, ambiguous) = select_into_target(
        &view.query,
        None,
        &target,
        &target_as_written,
        &target_cols,
        dialect,
        opts,
    )?;
    notes.append(&mut more_notes);
    if ambiguous {
        return Ok(InsertLineageResult {
            edges: vec![],
            notes,
            ir_statement: unsupported(
                "case_collision",
                "ambiguous identifier case without dialect context",
            ),
        });
    }

    Ok(InsertLineageResult {
        edges,
        notes,
        ir_statement: IrStatement::CreateView(CreateViewStmt {
            target: fqn_to_qualified(&target),
            source: Box::new(IrStatement::Select(SelectStmt {
                projections: vec![],
                from: vec![],
                unknowns: vec![],
            })),
        }),
    })
}

fn extract_create_table(
    ct: &CreateTable,
    dialect: &str,
    opts: AnalyzeOptions<'_>,
) -> Result<InsertLineageResult, AdapterError> {
    let mut notes = Vec::new();
    let Some(query) = ct.as_select.as_ref() else {
        notes.push("create_table_without_select".into());
        return Ok(empty_result(
            notes,
            "ctas_missing_select",
            "CREATE TABLE without AS SELECT",
        ));
    };
    let target_raw = table_fqn_raw(&ct.name, dialect, opts.default_schema)?;
    let target = display_table(&target_raw, dialect, &BTreeSet::new());

    let selects = collect_selects(query);
    if selects.is_empty() {
        notes.push("ctas_missing_select".into());
        return Ok(empty_result(
            notes,
            "missing_select",
            "CTAS query is not a SELECT",
        ));
    }
    let target_cols = infer_projection_names(selects[0], dialect);
    if target_cols.is_empty() {
        notes.push("TARGET_COLUMNS_UNKNOWN".into());
        return Ok(empty_result(
            notes,
            "ctas_columns_unknown",
            "CTAS without inferable target columns",
        ));
    }

    let target_as_written = table_fqn_as_written(&ct.name, opts.default_schema);
    let (edges, mut more_notes, ambiguous) = select_into_target(
        query,
        ct.with_cte.as_ref(),
        &target,
        &target_as_written,
        &target_cols,
        dialect,
        opts,
    )?;
    notes.append(&mut more_notes);
    if ambiguous {
        return Ok(InsertLineageResult {
            edges: vec![],
            notes,
            ir_statement: unsupported(
                "case_collision",
                "ambiguous identifier case without dialect context",
            ),
        });
    }

    Ok(InsertLineageResult {
        edges,
        notes,
        ir_statement: IrStatement::CreateTableAs(CreateTableAsStmt {
            target: fqn_to_qualified(&target),
            source: Box::new(IrStatement::Select(SelectStmt {
                projections: vec![],
                from: vec![],
                unknowns: vec![],
            })),
        }),
    })
}

fn select_into_target(
    query: &Expression,
    with_clause: Option<&With>,
    target: &str,
    target_as_written: &str,
    target_cols: &[String],
    dialect: &str,
    opts: AnalyzeOptions<'_>,
) -> Result<(Vec<ColumnEdge>, Vec<String>, bool), AdapterError> {
    let mut notes = Vec::new();
    let query_withs = collect_query_withs(query);
    let selects = collect_selects(query);
    if selects.is_empty() {
        notes.push("missing_select_args".into());
        return Ok((vec![], notes, false));
    }

    let mut colliding_lowers: BTreeSet<String> = BTreeSet::new();
    {
        let mut variants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for c in target_cols {
            variants
                .entry(c.to_ascii_lowercase())
                .or_default()
                .insert(c.clone());
        }
        for (k, vals) in variants {
            if vals.len() > 1 {
                colliding_lowers.insert(k);
            }
        }
    }

    let mut edges: Vec<ColumnEdge> = Vec::new();
    let mut ambiguous = false;
    let catalog = opts.catalog;
    // Folded table key -> as-written spelling. A key seen with two spellings, or with an
    // unknown spelling, maps to None so no as-written name is ever guessed.
    let mut names: BTreeMap<String, Option<String>> = BTreeMap::new();
    note_table_name(&mut names, target, Some(target_as_written));

    for select in selects {
        if let Some(reason) = catalog_case_collision(catalog, dialect) {
            notes.push(reason);
            ambiguous = true;
            continue;
        }

        let mut scope = ScopeEnv::default();
        let mut subcols = SubqueryCols::new();
        if let Some(with) = with_clause {
            register_ctes(with, &mut scope, &mut subcols, dialect, opts, &mut notes);
        }
        for qwith in &query_withs {
            register_ctes(qwith, &mut scope, &mut subcols, dialect, opts, &mut notes);
        }
        if let Some(sw) = &select.with {
            let already = query_withs.iter().any(|w| std::ptr::eq(*w, sw));
            if !already {
                register_ctes(sw, &mut scope, &mut subcols, dialect, opts, &mut notes);
            }
        }
        let mut scope_notes = Vec::new();
        populate_from(
            select,
            &mut scope,
            &mut subcols,
            dialect,
            opts,
            &mut scope_notes,
        );
        notes.append(&mut scope_notes);
        for rel in scope.relations() {
            note_table_name(&mut names, &rel.fqn, rel.as_written.as_deref());
        }

        if detect_table_case_collision(&scope) {
            notes.push("DIALECT_SETTING_REQUIRED".into());
            ambiguous = true;
            continue;
        }

        if detect_case_collision_projections(select, dialect) {
            notes.push("DIALECT_SETTING_REQUIRED".into());
            ambiguous = true;
            continue;
        }

        let (proj_edges, proj_notes, unresolved) = projection_edges(
            select,
            &scope,
            &subcols,
            target,
            target_cols,
            dialect,
            opts,
            &colliding_lowers,
        )?;
        notes.extend(proj_notes);
        if unresolved {
            notes.push("UNRESOLVED_COLUMN".into());
            ambiguous = true;
            continue;
        }
        edges.extend(proj_edges);

        for join in &select.joins {
            if let Some(on) = &join.on {
                let cols = collect_columns_masked(on, &scope, &subcols, dialect, opts, false);
                for (src_t, src_c, _, _) in cols {
                    for tgt_c in target_cols {
                        edges.push(indirect_edge(&src_t, &src_c, target, tgt_c, "JOIN"));
                    }
                }
            }
        }
        if let Some(from) = &select.from {
            for expr in &from.expressions {
                collect_join_edges(
                    expr,
                    &scope,
                    &subcols,
                    target,
                    target_cols,
                    dialect,
                    opts,
                    &mut edges,
                );
            }
        }

        let filter_cols = select
            .where_clause
            .as_ref()
            .map(|w| collect_columns_masked(&w.this, &scope, &subcols, dialect, opts, false))
            .unwrap_or_default();
        for (src_t, src_c, _, _) in filter_cols {
            for tgt_c in target_cols {
                edges.push(indirect_edge(&src_t, &src_c, target, tgt_c, "FILTER"));
            }
        }

        if let Some(having) = &select.having {
            let cols = collect_columns_masked(&having.this, &scope, &subcols, dialect, opts, false);
            for (src_t, src_c, _, _) in cols {
                for tgt_c in target_cols {
                    edges.push(indirect_edge(&src_t, &src_c, target, tgt_c, "FILTER"));
                }
            }
        }

        if let Some(group_by) = &select.group_by {
            for e in &group_by.expressions {
                for (src_t, src_c, _, _) in
                    collect_columns_masked(e, &scope, &subcols, dialect, opts, false)
                {
                    for tgt_c in target_cols {
                        edges.push(indirect_edge(&src_t, &src_c, target, tgt_c, "GROUP_BY"));
                    }
                }
            }
        }

        let _ = &mut subcols;
    }

    if matches!(normalize_dialect(dialect), Some("mysql" | "tsql")) {
        if opts.case_sensitive_relations.is_some() {
            for e in &mut edges {
                e.source_table_as_written = names.get(&e.source_table).cloned().flatten();
                e.target_table_as_written = names.get(&e.target_table).cloned().flatten();
            }
        } else if !edges.is_empty() {
            notes.push("CASE_SETTING_UNSPECIFIED".into());
        }
    }

    Ok((dedupe_edges(edges), notes, ambiguous))
}

/// Record the spelling seen for a folded table key. Conflicting spellings, or an unknown
/// spelling, poison the key to `None`.
fn note_table_name(
    names: &mut BTreeMap<String, Option<String>>,
    key: &str,
    spelling: Option<&str>,
) {
    let value = spelling.map(str::to_string);
    match names.get(key) {
        None => {
            names.insert(key.to_string(), value);
        }
        Some(existing) if *existing != value => {
            names.insert(key.to_string(), None);
        }
        Some(_) => {}
    }
}

/// Table name as typed, using the same parts as `table_fqn_raw` without folding.
/// The default schema is spelled as the caller supplied it.
fn table_fqn_as_written(t: &TableRef, default_schema: Option<&str>) -> String {
    let mut parts = Vec::new();
    if let Some(c) = &t.catalog {
        parts.push(c.name.clone());
    }
    if let Some(s) = &t.schema {
        parts.push(s.name.clone());
    } else if t.catalog.is_none() {
        if let Some(ds) = default_schema {
            parts.push(ds.to_string());
        }
    }
    parts.push(t.name.name.clone());
    parts.join(".")
}

fn infer_projection_names(select: &Select, dialect: &str) -> Vec<String> {
    let empty_scope = ScopeEnv::default();
    let empty_sub = SubqueryCols::new();
    let opts = AnalyzeOptions::default();
    let mut cols = Vec::new();
    for proj in &select.expressions {
        let (name, _, _) = projection_sources(proj, &empty_scope, &empty_sub, dialect, opts);
        if let Some(n) = name {
            cols.push(n);
        }
    }
    cols
}

fn register_ctes(
    with: &With,
    scope: &mut ScopeEnv,
    subcols: &mut SubqueryCols,
    dialect: &str,
    opts: AnalyzeOptions<'_>,
    notes: &mut Vec<String>,
) {
    for cte in &with.ctes {
        // CTE bodies may reference earlier CTEs already present in `scope`/`subcols`,
        // and recursive CTEs may self-reference their anchor term.
        register_subquery_with_parent(
            &cte.this,
            &cte.alias,
            &cte.columns,
            with.recursive,
            false,
            false,
            scope,
            subcols,
            dialect,
            opts,
            notes,
        );
    }
}

fn empty_result(notes: Vec<String>, code: &str, message: &str) -> InsertLineageResult {
    InsertLineageResult {
        edges: vec![],
        notes,
        ir_statement: unsupported(code, message),
    }
}

fn unsupported(code: &str, message: &str) -> IrStatement {
    IrStatement::Unsupported(UnsupportedNode {
        reason_code: code.into(),
        message: message.into(),
        source_span: None,
        upstream_node_kind: Some("Statement".into()),
    })
}

fn scope_first_table_hint(
    query: Option<&Expression>,
    dialect: &str,
    opts: AnalyzeOptions<'_>,
) -> Option<String> {
    let selects = query.map(collect_selects).unwrap_or_default();
    let select = selects.first()?;
    let mut scope = ScopeEnv::default();
    let mut subcols = SubqueryCols::new();
    let mut notes = Vec::new();
    populate_from(select, &mut scope, &mut subcols, dialect, opts, &mut notes);
    scope.relations().first().map(|r| r.fqn.clone())
}

fn collect_query_withs(expr: &Expression) -> Vec<&With> {
    let mut out = Vec::new();
    match expr {
        Expression::Select(s) => {
            if let Some(w) = &s.with {
                out.push(w);
            }
        }
        Expression::Union(u) => {
            if let Some(w) = &u.with {
                out.push(w);
            }
            out.extend(collect_query_withs(&u.left));
            out.extend(collect_query_withs(&u.right));
        }
        Expression::Intersect(i) => {
            if let Some(w) = &i.with {
                out.push(w);
            }
            out.extend(collect_query_withs(&i.left));
            out.extend(collect_query_withs(&i.right));
        }
        Expression::Except(e) => {
            if let Some(w) = &e.with {
                out.push(w);
            }
            out.extend(collect_query_withs(&e.left));
            out.extend(collect_query_withs(&e.right));
        }
        Expression::Subquery(s) => {
            out.extend(collect_query_withs(&s.this));
        }
        Expression::Alias(a) => {
            out.extend(collect_query_withs(&a.this));
        }
        _ => {}
    }
    out
}

fn collect_selects(expr: &Expression) -> Vec<&Select> {
    match expr {
        Expression::Select(s) => vec![s.as_ref()],
        Expression::Union(u) => {
            let mut out = collect_selects(&u.left);
            out.extend(collect_selects(&u.right));
            out
        }
        Expression::Intersect(i) => {
            let mut out = collect_selects(&i.left);
            out.extend(collect_selects(&i.right));
            out
        }
        Expression::Except(e) => {
            let mut out = collect_selects(&e.left);
            out.extend(collect_selects(&e.right));
            out
        }
        Expression::Subquery(s) => collect_selects(&s.this),
        Expression::Alias(a) => collect_selects(&a.this),
        Expression::JoinedTable(j) => collect_selects(&j.left),
        _ => vec![],
    }
}

fn populate_from(
    select: &Select,
    scope: &mut ScopeEnv,
    subcols: &mut SubqueryCols,
    dialect: &str,
    opts: AnalyzeOptions<'_>,
    notes: &mut Vec<String>,
) {
    if let Some(from) = &select.from {
        for expr in &from.expressions {
            register_from_expr(expr, scope, subcols, dialect, opts, notes);
        }
    }
    for join in &select.joins {
        register_from_expr(&join.this, scope, subcols, dialect, opts, notes);
    }
}

fn register_from_expr(
    expr: &Expression,
    scope: &mut ScopeEnv,
    subcols: &mut SubqueryCols,
    dialect: &str,
    opts: AnalyzeOptions<'_>,
    notes: &mut Vec<String>,
) {
    match expr {
        Expression::Table(t) => push_table(t, None, scope, dialect, opts, notes),
        Expression::Alias(a) => match &a.this {
            Expression::Table(t) => {
                let alias = graph_ident(&a.alias.name, dialect, a.alias.quoted)
                    .unwrap_or_else(|_| a.alias.name.to_ascii_lowercase());
                push_table(t, Some(alias), scope, dialect, opts, notes);
            }
            Expression::Subquery(s) => {
                register_subquery_with_parent(
                    &s.this,
                    &a.alias,
                    &s.column_aliases,
                    false,
                    false,
                    true,
                    scope,
                    subcols,
                    dialect,
                    opts,
                    notes,
                );
            }
            Expression::Select(_)
            | Expression::Union(_)
            | Expression::Intersect(_)
            | Expression::Except(_) => {
                register_subquery_with_parent(
                    &a.this,
                    &a.alias,
                    &[],
                    false,
                    false,
                    true,
                    scope,
                    subcols,
                    dialect,
                    opts,
                    notes,
                );
            }
            Expression::Lateral(lat) => {
                let col_ids: Vec<Identifier> = lat
                    .column_aliases
                    .iter()
                    .map(|c| Identifier::new(c.clone()))
                    .collect();
                register_subquery_with_parent(
                    &lat.this, &a.alias, &col_ids, false, true, true, scope, subcols, dialect,
                    opts, notes,
                );
            }
            _ => notes.push("unsupported_from_expr".into()),
        },
        Expression::Subquery(s) => {
            if let Some(alias) = &s.alias {
                register_subquery_with_parent(
                    &s.this,
                    alias,
                    &s.column_aliases,
                    false,
                    false,
                    true,
                    scope,
                    subcols,
                    dialect,
                    opts,
                    notes,
                );
            } else {
                notes.push("subquery_without_alias".into());
            }
        }
        Expression::Lateral(lat) => {
            let alias_id = lat
                .alias
                .as_ref()
                .map(|a| Identifier {
                    name: a.clone(),
                    quoted: lat.alias_quoted,
                    trailing_comments: vec![],
                    span: None,
                })
                .or_else(|| match lat.this.as_ref() {
                    Expression::Subquery(sq) => sq.alias.clone(),
                    Expression::Alias(a) => Some(a.alias.clone()),
                    _ => None,
                });
            let col_ids: Vec<Identifier> = lat
                .column_aliases
                .iter()
                .map(|c| Identifier::new(c.clone()))
                .collect();
            if let Some(alias) = alias_id {
                let inner_expr = match lat.this.as_ref() {
                    Expression::Subquery(sq) => &sq.this,
                    Expression::Alias(a) => &a.this,
                    other => other,
                };
                register_subquery_with_parent(
                    inner_expr, &alias, &col_ids, false, true, true, scope, subcols, dialect, opts,
                    notes,
                );
            } else {
                notes.push("lateral_without_alias".into());
            }
        }
        Expression::JoinedTable(j) => {
            register_from_expr(&j.left, scope, subcols, dialect, opts, notes);
            for join in &j.joins {
                register_from_expr(&join.this, scope, subcols, dialect, opts, notes);
            }
        }
        _ => notes.push("unsupported_from_expr".into()),
    }
}

fn select_references_unqualified_name(select: &Select, target_alias: &str, dialect: &str) -> bool {
    let norm = |id: &Identifier| -> String {
        if normalize_is_postgres(dialect) {
            fold_ident(&id.name, dialect, id.quoted).unwrap_or_else(|_| id.name.clone())
        } else {
            graph_ident(&id.name, dialect, id.quoted)
                .unwrap_or_else(|_| id.name.to_ascii_lowercase())
        }
    };
    let mut check_expr = |e: &Expression| -> bool {
        for node in e.dfs() {
            if let Expression::Table(t) = node {
                if t.schema.is_none() && t.catalog.is_none() && norm(&t.name) == target_alias {
                    return true;
                }
            }
        }
        false
    };
    if let Some(from) = &select.from {
        if from.expressions.iter().any(&mut check_expr) {
            return true;
        }
    }
    select.joins.iter().any(|j| check_expr(&j.this))
}

#[allow(clippy::too_many_arguments)]
fn register_subquery_with_parent(
    inner: &Expression,
    alias_id: &Identifier,
    col_aliases: &[Identifier],
    is_recursive: bool,
    inherit_from_scope: bool,
    push_as_relation: bool,
    parent_scope: &mut ScopeEnv,
    parent_subcols: &mut SubqueryCols,
    dialect: &str,
    opts: AnalyzeOptions<'_>,
    notes: &mut Vec<String>,
) {
    let alias = if normalize_is_postgres(dialect) {
        fold_ident(&alias_id.name, dialect, alias_id.quoted)
            .unwrap_or_else(|_| alias_id.name.clone())
    } else {
        graph_ident(&alias_id.name, dialect, alias_id.quoted)
            .unwrap_or_else(|_| alias_id.name.to_ascii_lowercase())
    };
    let inner_withs = collect_query_withs(inner);
    let selects = collect_selects(inner);
    let mut out_names: Vec<String> = Vec::new();
    let mut col_sources: Vec<Vec<(String, String, bool, bool)>> = Vec::new();

    if !selects.is_empty() {
        // Base scope for CTE/derived body: prior CTEs (plus outer FROM relations when LATERAL).
        let mut shared_cte_scope = if inherit_from_scope {
            parent_scope.clone()
        } else {
            parent_scope.with_only_ctes()
        };
        let mut shared_sub = parent_subcols.clone();
        for w in &inner_withs {
            register_ctes(
                w,
                &mut shared_cte_scope,
                &mut shared_sub,
                dialect,
                opts,
                notes,
            );
        }

        // Order branches: anchor (non-self-referencing) branches first when recursive.
        let mut ordered_selects: Vec<&Select> = Vec::with_capacity(selects.len());
        if is_recursive && selects.len() > 1 {
            for s in &selects {
                if !select_references_unqualified_name(s, &alias, dialect) {
                    ordered_selects.push(*s);
                }
            }
            for s in &selects {
                if select_references_unqualified_name(s, &alias, dialect) {
                    ordered_selects.push(*s);
                }
            }
        } else {
            ordered_selects.extend(selects.iter().copied());
        }

        let explicit_col_names: Vec<String> = col_aliases
            .iter()
            .filter_map(|c| {
                if normalize_is_postgres(dialect) {
                    fold_ident(&c.name, dialect, c.quoted).ok()
                } else {
                    graph_ident(&c.name, dialect, c.quoted).ok()
                }
            })
            .collect();

        for (branch_idx, sel) in ordered_selects.iter().enumerate() {
            let mut body_scope = shared_cte_scope.clone();
            let mut body_sub = shared_sub.clone();

            // If this is a recursive branch and anchor columns are already known,
            // bind `alias` to the anchor's resolved base sources so self-references
            // resolve cleanly without fabricating a physical table named `alias`.
            if is_recursive && branch_idx > 0 && !out_names.is_empty() {
                for (i, col_name) in out_names.iter().enumerate() {
                    if let Some(srcs) = col_sources.get(i) {
                        body_sub.insert(format!("{alias}.{col_name}"), srcs.clone());
                    }
                }
                body_scope.define_cte(
                    alias.clone(),
                    RelationBinding {
                        fqn: alias.clone(),
                        raw_fqn: Some(alias.clone()),
                        as_written: None,
                        alias: Some(alias.clone()),
                        columns: Some(out_names.clone()),
                        complete: true,
                    },
                );
            }

            if let Some(sw) = &sel.with {
                let already = inner_withs.iter().any(|w| std::ptr::eq(*w, sw));
                if !already {
                    register_ctes(sw, &mut body_scope, &mut body_sub, dialect, opts, notes);
                }
            }
            populate_from(sel, &mut body_scope, &mut body_sub, dialect, opts, notes);

            let mut branch_cols: Vec<(Option<String>, Vec<(String, String, bool, bool)>)> =
                Vec::new();
            for proj in &sel.expressions {
                if is_star(proj) {
                    let expanded =
                        expand_star(proj, &body_scope, &body_sub, dialect, opts.catalog, notes);
                    for (cname, srcs) in expanded {
                        branch_cols.push((Some(cname), srcs));
                    }
                } else {
                    let (out_name, sources, transform) =
                        projection_sources(proj, &body_scope, &body_sub, dialect, opts);
                    let expanded: Vec<(String, String, bool, bool)> = sources
                        .into_iter()
                        .flat_map(|(t, c, m, x)| {
                            let key = format!("{t}.{c}");
                            if let Some(mapped) =
                                body_sub.get(&key).or_else(|| parent_subcols.get(&key))
                            {
                                mapped
                                    .iter()
                                    .map(|(bt, bc, bm, bx)| {
                                        (bt.clone(), bc.clone(), *bm || m, *bx || x || transform)
                                    })
                                    .collect::<Vec<_>>()
                            } else {
                                vec![(t, c, m, x || transform)]
                            }
                        })
                        .filter(|(t, _, _, _)| !(is_recursive && t == &alias))
                        .collect();
                    branch_cols.push((out_name, expanded));
                }
            }

            if out_names.is_empty() {
                for (idx, (inferred, srcs)) in branch_cols.into_iter().enumerate() {
                    let cname = explicit_col_names
                        .get(idx)
                        .cloned()
                        .or(inferred)
                        .unwrap_or_else(|| format!("col_{idx}"));
                    out_names.push(cname);
                    col_sources.push(srcs);
                }
            } else {
                for (idx, (_inferred, srcs)) in branch_cols.into_iter().enumerate() {
                    if let Some(slot) = col_sources.get_mut(idx) {
                        for item in srcs {
                            if !slot.contains(&item) {
                                slot.push(item);
                            }
                        }
                    }
                }
            }
        }

        for (cname, srcs) in out_names.iter().zip(col_sources) {
            parent_subcols.insert(format!("{alias}.{cname}"), srcs);
        }
    }
    let rel = RelationBinding {
        fqn: alias.clone(),
        raw_fqn: Some(alias.clone()),
        as_written: None,
        alias: Some(alias.clone()),
        columns: Some(out_names),
        complete: true,
    };
    if push_as_relation {
        parent_scope.push_relation(rel);
    } else {
        parent_scope.define_cte(alias, rel);
    }
}

fn push_table(
    t: &TableRef,
    alias_override: Option<String>,
    scope: &mut ScopeEnv,
    dialect: &str,
    opts: AnalyzeOptions<'_>,
    notes: &mut Vec<String>,
) {
    // If this bare name matches an already-defined CTE, bind to that CTE.
    let bare = graph_ident(&t.name.name, dialect, t.name.quoted)
        .unwrap_or_else(|_| t.name.name.to_ascii_lowercase());
    let bare = if normalize_is_postgres(dialect) {
        fold_ident(&t.name.name, dialect, t.name.quoted).unwrap_or(bare)
    } else {
        bare
    };
    if t.schema.is_none() && t.catalog.is_none() {
        if let Some(cte) = scope.resolve_table(&bare) {
            if cte.fqn == bare || cte.alias.as_deref() == Some(bare.as_str()) {
                let mut rel = cte.clone();
                let effective_alias = alias_override.or_else(|| {
                    t.alias.as_ref().and_then(|a| {
                        if normalize_is_postgres(dialect) {
                            fold_ident(&a.name, dialect, a.quoted).ok()
                        } else {
                            graph_ident(&a.name, dialect, a.quoted).ok()
                        }
                    })
                });
                if let Some(a) = effective_alias {
                    rel.alias = Some(a);
                }
                scope.push_relation(rel);
                return;
            }
        }
    }
    match table_to_relation(t, dialect, alias_override, opts) {
        Ok(rel) => scope.push_relation(rel),
        Err(_) => notes.push("unresolved_table_ref".into()),
    }
}

fn table_to_relation(
    t: &TableRef,
    dialect: &str,
    alias_override: Option<String>,
    opts: AnalyzeOptions<'_>,
) -> Result<RelationBinding, AdapterError> {
    let fqn_raw = table_fqn_raw(t, dialect, opts.default_schema)?;
    let fqn = display_table(&fqn_raw, dialect, &BTreeSet::new());
    let alias = alias_override.or_else(|| {
        t.alias
            .as_ref()
            .and_then(|a| graph_ident(&a.name, dialect, a.quoted).ok())
    });
    let columns = opts
        .catalog
        .and_then(|c| lookup_catalog(c, &fqn_raw, dialect));
    let raw_spelling = {
        let mut parts = Vec::new();
        if let Some(c) = &t.catalog {
            parts.push(c.name.clone());
        }
        if let Some(s) = &t.schema {
            parts.push(s.name.clone());
        }
        parts.push(t.name.name.clone());
        parts.join(".")
    };
    Ok(RelationBinding {
        fqn,
        raw_fqn: Some(raw_spelling),
        as_written: Some(table_fqn_as_written(t, opts.default_schema)),
        alias,
        columns: columns.clone(),
        complete: columns.is_some(),
    })
}

fn table_fqn_raw(
    t: &TableRef,
    dialect: &str,
    default_schema: Option<&str>,
) -> Result<String, AdapterError> {
    let name = graph_ident(&t.name.name, dialect, t.name.quoted)
        .map_err(|e| AdapterError::Unsupported(e.to_string()))?;
    let name = if normalize_is_oracle(dialect) && !t.name.quoted {
        fold_ident(&t.name.name, dialect, false).unwrap_or(name)
    } else if normalize_is_postgres(dialect) {
        fold_ident(&t.name.name, dialect, t.name.quoted).unwrap_or(name)
    } else {
        name
    };
    let mut parts = Vec::new();
    if let Some(catalog) = &t.catalog {
        parts.push(part_name(catalog, dialect)?);
    }
    if let Some(schema) = &t.schema {
        parts.push(part_name(schema, dialect)?);
    } else if t.catalog.is_none() {
        if let Some(ds) = default_schema {
            let folded = if normalize_is_postgres(dialect) {
                fold_ident(ds, dialect, false).unwrap_or_else(|_| ds.to_ascii_lowercase())
            } else if normalize_is_oracle(dialect) {
                fold_ident(ds, dialect, false).unwrap_or_else(|_| ds.to_ascii_uppercase())
            } else {
                ds.to_ascii_lowercase()
            };
            parts.push(folded);
        }
    }
    parts.push(name);
    Ok(parts.join("."))
}

fn part_name(
    id: &polyglot_sql::expressions::Identifier,
    dialect: &str,
) -> Result<String, AdapterError> {
    if normalize_is_oracle(dialect) && !id.quoted {
        fold_ident(&id.name, dialect, false).map_err(|e| AdapterError::Unsupported(e.to_string()))
    } else if normalize_is_postgres(dialect) {
        fold_ident(&id.name, dialect, id.quoted)
            .map_err(|e| AdapterError::Unsupported(e.to_string()))
    } else {
        graph_ident(&id.name, dialect, id.quoted)
            .map_err(|e| AdapterError::Unsupported(e.to_string()))
    }
}

fn normalize_is_oracle(dialect: &str) -> bool {
    matches!(dialect.to_ascii_lowercase().as_str(), "oracle")
}
fn normalize_is_postgres(dialect: &str) -> bool {
    matches!(
        dialect.to_ascii_lowercase().as_str(),
        "postgres" | "postgresql" | "pg"
    )
}

fn lookup_catalog(catalog: &CatalogMap, table_fqn: &str, dialect: &str) -> Option<Vec<String>> {
    // Try exact, folded, and quote-stripped keys.
    let candidates = [
        table_fqn.to_string(),
        table_fqn.replace('"', ""),
        display_table(table_fqn, dialect, &BTreeSet::new()),
    ];
    for key in &candidates {
        if let Some(cols) = catalog.get(key) {
            return Some(normalize_catalog_cols(cols, dialect));
        }
    }
    // Case-insensitive key match for setting-dependent dialects.
    let want = table_fqn.replace('"', "").to_ascii_lowercase();
    for (k, cols) in catalog {
        let kk = k.replace('"', "").to_ascii_lowercase();
        if kk == want {
            return Some(normalize_catalog_cols(cols, dialect));
        }
    }
    None
}

fn normalize_catalog_cols(cols: &[String], dialect: &str) -> Vec<String> {
    cols.iter()
        .map(|c| {
            let (name, quoted) = strip_sql_quotes(c);
            if normalize_is_postgres(dialect) {
                // Postgres catalog keys preserve supplied case after quote strip.
                name
            } else {
                graph_ident(&name, dialect, quoted).unwrap_or(name)
            }
        })
        .collect()
}

fn strip_sql_quotes(token: &str) -> (String, bool) {
    let s = token.trim();
    if s.len() >= 2 {
        let b = s.as_bytes();
        let pairs = [(b'"', b'"'), (b'`', b'`'), (b'[', b']')];
        for (l, r) in pairs {
            if b[0] == l && b[s.len() - 1] == r {
                let inner = &s[1..s.len() - 1];
                let closing = r as char;
                return (
                    inner.replace(&format!("{closing}{closing}"), &closing.to_string()),
                    true,
                );
            }
        }
    }
    (s.to_string(), false)
}

fn detect_table_case_collision(scope: &ScopeEnv) -> bool {
    let mut folded: BTreeMap<String, String> = BTreeMap::new();
    for rel in scope.relations() {
        let raw = rel.raw_fqn.as_ref().unwrap_or(&rel.fqn);
        let key = raw.to_ascii_lowercase();
        if let Some(prev) = folded.get(&key) {
            if prev != raw {
                return true;
            }
        } else {
            folded.insert(key, raw.clone());
        }
    }
    false
}

fn catalog_case_collision(catalog: Option<&CatalogMap>, dialect: &str) -> Option<String> {
    let catalog = catalog?;
    let mut folded: BTreeMap<String, String> = BTreeMap::new();
    for key in catalog.keys() {
        let norm = key.replace('"', "").to_ascii_lowercase();
        if let Some(prev) = folded.get(&norm) {
            if prev != key {
                let _ = dialect;
                return Some("CATALOG_CASE_COLLISION".into());
            }
        } else {
            folded.insert(norm, key.clone());
        }
    }
    None
}

fn detect_case_collision_projections(select: &Select, dialect: &str) -> bool {
    // Setting-dependent dialects without DialectContext: two projections that
    // differ only by case are INCONCLUSIVE.
    let d = dialect.to_ascii_lowercase();
    if matches!(d.as_str(), "postgres" | "postgresql" | "oracle") {
        return false;
    }
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for proj in &select.expressions {
        let raw = match proj {
            Expression::Column(c) => c.name.name.clone(),
            Expression::Alias(a) => a.alias.name.clone(),
            _ => continue,
        };
        let key = raw.to_ascii_lowercase();
        if let Some(prev) = seen.get(&key) {
            if prev != &raw {
                return true;
            }
        } else {
            seen.insert(key, raw);
        }
    }
    false
}

fn collect_join_edges(
    expr: &Expression,
    scope: &ScopeEnv,
    subcols: &SubqueryCols,
    target: &str,
    target_cols: &[String],
    dialect: &str,
    opts: AnalyzeOptions<'_>,
    edges: &mut Vec<ColumnEdge>,
) {
    if let Expression::JoinedTable(j) = expr {
        for join in &j.joins {
            if let Some(on) = &join.on {
                for (src_t, src_c, _, _) in
                    collect_columns_masked(on, scope, subcols, dialect, opts, false)
                {
                    for tgt_c in target_cols {
                        edges.push(indirect_edge(&src_t, &src_c, target, tgt_c, "JOIN"));
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn projection_edges(
    select: &Select,
    scope: &ScopeEnv,
    subcols: &SubqueryCols,
    target: &str,
    target_cols: &[String],
    dialect: &str,
    opts: AnalyzeOptions<'_>,
    colliding_lowers: &BTreeSet<String>,
) -> Result<(Vec<ColumnEdge>, Vec<String>, bool), AdapterError> {
    let mut edges = Vec::new();
    let mut notes = Vec::new();
    let mut unresolved = false;

    // Expand stars into virtual projection list aligned to target_cols.
    let mut expanded: Vec<(usize, Vec<(String, String, bool, bool)>, bool)> = Vec::new();
    let mut row_counts = BTreeSet::new();
    let mut logical_idx = 0usize;
    for proj in &select.expressions {
        if is_star(proj) {
            let star_cols = expand_star(proj, scope, subcols, dialect, opts.catalog, &mut notes);
            if star_cols.is_empty() {
                return Ok((vec![], notes, false));
            }
            for (_cname, srcs) in star_cols {
                let any_xform = srcs.iter().any(|(_, _, m, x)| *m || *x);
                expanded.push((logical_idx, srcs, any_xform));
                logical_idx += 1;
            }
        } else {
            let expr = match proj {
                Expression::Alias(alias) => &alias.this,
                expr => expr,
            };
            if matches!(expr, Expression::Count(count) if (count.star || count.this.as_ref().is_some_and(is_star)) && count.filter.is_none())
            {
                row_counts.insert(logical_idx);
            }
            let (_out, sources, transform) =
                projection_sources(proj, scope, subcols, dialect, opts);
            expanded.push((logical_idx, sources, transform));
            logical_idx += 1;
        }
    }

    if expanded.len() != target_cols.len() {
        notes.push(format!(
            "projection_arity_mismatch:{}:{}",
            expanded.len(),
            target_cols.len()
        ));
    }

    for (idx, (_li, sources, transform)) in expanded.into_iter().enumerate() {
        let Some(tgt_col) = target_cols.get(idx) else {
            continue;
        };
        let tgt_disp = display_ident(tgt_col, dialect, colliding_lowers);
        if row_counts.contains(&idx)
            && !scope.relations().is_empty()
            && scope.relations().iter().all(|rel| rel.as_written.is_some())
        {
            for rel in scope.relations() {
                edges.push(indirect_edge(&rel.fqn, "*", target, &tgt_disp, "ROWSET"));
            }
            continue;
        }
        if sources.is_empty() {
            notes.push(format!("no_sources_for_target:{tgt_disp}"));
            unresolved = true;
            continue;
        }
        for (src_t, src_c, masking, src_xform) in sources {
            edges.push(ColumnEdge {
                source_table: display_table(&src_t, dialect, colliding_lowers),
                source_column: display_ident(&src_c, dialect, colliding_lowers),
                target_table: display_table(target, dialect, colliding_lowers),
                target_column: tgt_disp.clone(),
                dependency_type: DependencyType::Direct,
                relation: if transform || src_xform || masking {
                    "TRANSFORM".into()
                } else {
                    "COPY".into()
                },
                transform_expr: None,
                masking_applied: masking,
                source_table_as_written: None,
                target_table_as_written: None,
            });
        }
    }
    Ok((edges, notes, unresolved))
}

#[allow(clippy::type_complexity)]
fn expand_star(
    proj: &Expression,
    scope: &ScopeEnv,
    subcols: &SubqueryCols,
    dialect: &str,
    catalog: Option<&CatalogMap>,
    notes: &mut Vec<String>,
) -> Vec<(String, Vec<(String, String, bool, bool)>)> {
    let table_qual = match proj {
        Expression::Star(s) => s.table.as_ref().map(|t| (t.name.clone(), t.quoted)),
        _ => None,
    };
    let rel = if let Some((q, quoted)) = table_qual {
        let key = if normalize_is_postgres(dialect) {
            fold_ident(&q, dialect, quoted).unwrap_or_else(|_| q.to_ascii_lowercase())
        } else {
            graph_ident(&q, dialect, quoted).unwrap_or_else(|_| q.to_ascii_lowercase())
        };
        scope.resolve_from_alias(&key)
    } else {
        scope.unique_base_table()
    };
    let Some(rel) = rel else {
        notes.push("star_without_unique_table".into());
        return vec![];
    };
    let cols = if let Some(cols) = &rel.columns {
        cols.clone()
    } else if let Some(cols) = catalog.and_then(|c| lookup_catalog(c, &rel.fqn, dialect)) {
        cols
    } else {
        notes.push("star_without_catalog".into());
        return vec![];
    };
    let sub_prefix = rel.alias.as_deref().unwrap_or(&rel.fqn);
    cols.into_iter()
        .map(|c| {
            let mapped = subcols
                .get(&format!("{sub_prefix}.{c}"))
                .or_else(|| subcols.get(&format!("{}.{c}", rel.fqn)))
                .cloned()
                .unwrap_or_else(|| vec![(rel.fqn.clone(), c.clone(), false, false)]);
            (c, mapped)
        })
        .collect()
}

fn is_star(expr: &Expression) -> bool {
    matches!(expr, Expression::Star(_))
}

#[allow(clippy::type_complexity)]
fn projection_sources(
    expr: &Expression,
    scope: &ScopeEnv,
    subcols: &SubqueryCols,
    dialect: &str,
    opts: AnalyzeOptions<'_>,
) -> (Option<String>, Vec<(String, String, bool, bool)>, bool) {
    match expr {
        Expression::Alias(a) => {
            let name = graph_ident(&a.alias.name, dialect, a.alias.quoted).ok();
            let (_, sources, transform) =
                projection_sources(&a.this, scope, subcols, dialect, opts);
            // Per-source masking already attached; transform if not pure column.
            let transform = transform || !matches!(a.this, Expression::Column(_));
            (name, sources, transform)
        }
        Expression::Column(c) => {
            let sources = resolve_column(c, scope, subcols, dialect, false);
            let name = graph_ident(&c.name.name, dialect, c.name.quoted).ok();
            let transform = sources.iter().any(|(_, _, _, x)| *x);
            (name, sources, transform)
        }
        Expression::Dot(_) => {
            if let Some(parts) = flatten_dot_ident_chain(expr) {
                let col_id = parts[parts.len() - 1];
                let sources = resolve_dot_column(&parts, scope, subcols, dialect, false);
                let name = graph_ident(&col_id.name, dialect, col_id.quoted).ok();
                let transform = sources.iter().any(|(_, _, _, x)| *x);
                return (name, sources, transform);
            }
            let sources = collect_columns_masked(expr, scope, subcols, dialect, opts, false);
            (None, sources, true)
        }
        other => {
            let sources = collect_columns_masked(other, scope, subcols, dialect, opts, false);
            (None, sources, true)
        }
    }
}

fn flatten_dot_ident_chain(expr: &Expression) -> Option<Vec<&Identifier>> {
    match expr {
        Expression::Dot(d) => {
            let mut parts = flatten_dot_ident_chain(&d.this)?;
            parts.push(&d.field);
            Some(parts)
        }
        Expression::Column(c) => {
            let mut parts = Vec::new();
            if let Some(t) = &c.table {
                parts.push(t);
            }
            parts.push(&c.name);
            Some(parts)
        }
        Expression::Identifier(id) => Some(vec![id]),
        _ => None,
    }
}

fn resolve_dot_column(
    parts: &[&Identifier],
    scope: &ScopeEnv,
    subcols: &SubqueryCols,
    dialect: &str,
    masking: bool,
) -> Vec<(String, String, bool, bool)> {
    if parts.len() < 2 {
        return vec![];
    }
    let col_id = parts[parts.len() - 1];
    let col_name = if normalize_is_oracle(dialect) && !col_id.quoted {
        fold_ident(&col_id.name, dialect, false)
            .unwrap_or_else(|_| col_id.name.to_ascii_uppercase())
    } else if normalize_is_postgres(dialect) {
        fold_ident(&col_id.name, dialect, col_id.quoted).unwrap_or_else(|_| col_id.name.clone())
    } else {
        graph_ident(&col_id.name, dialect, col_id.quoted)
            .unwrap_or_else(|_| col_id.name.to_ascii_lowercase())
    };
    let table_fqn = parts[..parts.len() - 1]
        .iter()
        .map(|p| {
            if normalize_is_oracle(dialect) && !p.quoted {
                fold_ident(&p.name, dialect, false).unwrap_or_else(|_| p.name.to_ascii_uppercase())
            } else if normalize_is_postgres(dialect) {
                fold_ident(&p.name, dialect, p.quoted).unwrap_or_else(|_| p.name.clone())
            } else {
                graph_ident(&p.name, dialect, p.quoted)
                    .unwrap_or_else(|_| p.name.to_ascii_lowercase())
            }
        })
        .collect::<Vec<_>>()
        .join(".");
    if let Some(rel) = scope.resolve_from_alias(&table_fqn) {
        if let Some(sources) = subcols
            .get(&format!("{table_fqn}.{col_name}"))
            .or_else(|| subcols.get(&format!("{}.{col_name}", rel.fqn)))
        {
            return sources
                .iter()
                .map(|(t, c, m, x)| (t.clone(), c.clone(), *m || masking, *x))
                .collect();
        }
        return vec![(rel.fqn.clone(), col_name, masking, false)];
    }
    vec![(table_fqn, col_name, masking, false)]
}

fn resolve_column(
    col: &Column,
    scope: &ScopeEnv,
    subcols: &SubqueryCols,
    dialect: &str,
    masking: bool,
) -> Vec<(String, String, bool, bool)> {
    let col_name = graph_ident(&col.name.name, dialect, col.name.quoted)
        .unwrap_or_else(|_| col.name.name.to_ascii_lowercase());
    // Prefer postgres/oracle fold when applicable for column names.
    let col_name = if normalize_is_oracle(dialect) && !col.name.quoted {
        fold_ident(&col.name.name, dialect, false).unwrap_or(col_name)
    } else if normalize_is_postgres(dialect) {
        fold_ident(&col.name.name, dialect, col.name.quoted).unwrap_or(col_name)
    } else {
        col_name
    };

    if let Some(table) = &col.table {
        let key = graph_ident(&table.name, dialect, table.quoted)
            .unwrap_or_else(|_| table.name.to_ascii_lowercase());
        let key = if normalize_is_postgres(dialect) {
            fold_ident(&table.name, dialect, table.quoted).unwrap_or(key)
        } else if normalize_is_oracle(dialect) && !table.quoted {
            fold_ident(&table.name, dialect, false).unwrap_or(key)
        } else {
            key
        };
        if let Some(rel) = scope.resolve_from_alias(&key) {
            if let Some(sources) = subcols
                .get(&format!("{key}.{col_name}"))
                .or_else(|| {
                    rel.alias
                        .as_ref()
                        .and_then(|a| subcols.get(&format!("{a}.{col_name}")))
                })
                .or_else(|| subcols.get(&format!("{}.{col_name}", rel.fqn)))
            {
                return sources
                    .iter()
                    .map(|(t, c, m, x)| (t.clone(), c.clone(), *m || masking, *x))
                    .collect();
            }
            return vec![(rel.fqn.clone(), col_name, masking, false)];
        }
        // Fallback: direct subquery/CTE alias lookup
        if let Some(sources) = subcols.get(&format!("{key}.{col_name}")) {
            return sources
                .iter()
                .map(|(t, c, m, x)| (t.clone(), c.clone(), *m || masking, *x))
                .collect();
        }
        return vec![(key, col_name, masking, false)];
    }
    if let Some(rel) = scope.resolve_unqualified_column(&col_name) {
        if let Some(alias) = &rel.alias {
            if let Some(sources) = subcols.get(&format!("{alias}.{col_name}")) {
                return sources
                    .iter()
                    .map(|(t, c, m, x)| (t.clone(), c.clone(), *m || masking, *x))
                    .collect();
            }
        }
        // CTE/subquery bound without separate alias field.
        if let Some(sources) = subcols.get(&format!("{}.{col_name}", rel.fqn)) {
            return sources
                .iter()
                .map(|(t, c, m, x)| (t.clone(), c.clone(), *m || masking, *x))
                .collect();
        }
        return vec![(rel.fqn.clone(), col_name, masking, false)];
    }
    vec![]
}

fn collect_columns_masked(
    expr: &Expression,
    scope: &ScopeEnv,
    subcols: &SubqueryCols,
    dialect: &str,
    opts: AnalyzeOptions<'_>,
    under_mask: bool,
) -> Vec<(String, String, bool, bool)> {
    let mut out = Vec::new();
    walk_columns(expr, scope, subcols, dialect, opts, under_mask, &mut out, 0);
    let mut seen = BTreeSet::new();
    out.into_iter()
        .filter(|x| seen.insert((x.0.clone(), x.1.clone(), x.2, x.3)))
        .collect()
}

fn walk_correlated_query(
    query: &Expression,
    outer_scope: &ScopeEnv,
    outer_subcols: &SubqueryCols,
    dialect: &str,
    opts: AnalyzeOptions<'_>,
    under_mask: bool,
    out: &mut Vec<(String, String, bool, bool)>,
    depth: usize,
) {
    if depth > 256 {
        return;
    }
    let inner_withs = collect_query_withs(query);
    let selects = collect_selects(query);
    let mut dummy_notes = Vec::new();
    for sel in selects {
        let mut child_scope = outer_scope.clone();
        let mut child_sub = outer_subcols.clone();
        for w in &inner_withs {
            register_ctes(
                w,
                &mut child_scope,
                &mut child_sub,
                dialect,
                opts,
                &mut dummy_notes,
            );
        }
        if let Some(sw) = &sel.with {
            let already = inner_withs.iter().any(|w| std::ptr::eq(*w, sw));
            if !already {
                register_ctes(
                    sw,
                    &mut child_scope,
                    &mut child_sub,
                    dialect,
                    opts,
                    &mut dummy_notes,
                );
            }
        }
        populate_from(
            sel,
            &mut child_scope,
            &mut child_sub,
            dialect,
            opts,
            &mut dummy_notes,
        );
        for proj in &sel.expressions {
            walk_columns(
                proj,
                &child_scope,
                &child_sub,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
        }
        if let Some(w) = &sel.where_clause {
            walk_columns(
                &w.this,
                &child_scope,
                &child_sub,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
        }
        for join in &sel.joins {
            if let Some(on) = &join.on {
                walk_columns(
                    on,
                    &child_scope,
                    &child_sub,
                    dialect,
                    opts,
                    under_mask,
                    out,
                    depth + 1,
                );
            }
        }
        if let Some(h) = &sel.having {
            walk_columns(
                &h.this,
                &child_scope,
                &child_sub,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
        }
        if let Some(gb) = &sel.group_by {
            for e in &gb.expressions {
                walk_columns(
                    e,
                    &child_scope,
                    &child_sub,
                    dialect,
                    opts,
                    under_mask,
                    out,
                    depth + 1,
                );
            }
        }
        if let Some(ob) = &sel.order_by {
            for o in &ob.expressions {
                walk_columns(
                    &o.this,
                    &child_scope,
                    &child_sub,
                    dialect,
                    opts,
                    under_mask,
                    out,
                    depth + 1,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_columns(
    expr: &Expression,
    scope: &ScopeEnv,
    subcols: &SubqueryCols,
    dialect: &str,
    opts: AnalyzeOptions<'_>,
    under_mask: bool,
    out: &mut Vec<(String, String, bool, bool)>,
    depth: usize,
) {
    if depth > 256 {
        return;
    }
    let mask_here = under_mask || is_masking_node(expr);
    match expr {
        Expression::Column(c) => {
            out.extend(resolve_column(c, scope, subcols, dialect, mask_here));
        }
        Expression::Dot(d) => {
            if let Some(parts) = flatten_dot_ident_chain(expr) {
                out.extend(resolve_dot_column(
                    &parts, scope, subcols, dialect, mask_here,
                ));
            } else {
                walk_columns(
                    &d.this,
                    scope,
                    subcols,
                    dialect,
                    opts,
                    mask_here,
                    out,
                    depth + 1,
                );
            }
        }
        Expression::Alias(a) => walk_columns(
            &a.this,
            scope,
            subcols,
            dialect,
            opts,
            mask_here,
            out,
            depth + 1,
        ),
        Expression::Coalesce(f) => {
            for e in &f.expressions {
                walk_columns(e, scope, subcols, dialect, opts, mask_here, out, depth + 1);
            }
        }
        Expression::Concat(b) => {
            // Binary concat: each side keeps its own masking status.
            walk_columns(
                &b.left,
                scope,
                subcols,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
            walk_columns(
                &b.right,
                scope,
                subcols,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
        }
        Expression::DPipe(d) => {
            walk_columns(
                &d.this,
                scope,
                subcols,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
            walk_columns(
                &d.expression,
                scope,
                subcols,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
        }
        Expression::Sum(f)
        | Expression::Avg(f)
        | Expression::Min(f)
        | Expression::Max(f)
        | Expression::ArrayAgg(f) => {
            walk_columns(
                &f.this,
                scope,
                subcols,
                dialect,
                opts,
                mask_here,
                out,
                depth + 1,
            );
            if let Some(filt) = &f.filter {
                walk_columns(
                    filt,
                    scope,
                    subcols,
                    dialect,
                    opts,
                    under_mask,
                    out,
                    depth + 1,
                );
            }
            for o in &f.order_by {
                walk_columns(
                    &o.this,
                    scope,
                    subcols,
                    dialect,
                    opts,
                    under_mask,
                    out,
                    depth + 1,
                );
            }
            if let Some((hm, _)) = &f.having_max {
                walk_columns(
                    hm,
                    scope,
                    subcols,
                    dialect,
                    opts,
                    under_mask,
                    out,
                    depth + 1,
                );
            }
            if let Some(lim) = &f.limit {
                walk_columns(
                    lim,
                    scope,
                    subcols,
                    dialect,
                    opts,
                    under_mask,
                    out,
                    depth + 1,
                );
            }
        }
        Expression::Count(f) => {
            if let Some(this) = &f.this {
                walk_columns(
                    this,
                    scope,
                    subcols,
                    dialect,
                    opts,
                    mask_here,
                    out,
                    depth + 1,
                );
            }
            if let Some(filt) = &f.filter {
                walk_columns(
                    filt,
                    scope,
                    subcols,
                    dialect,
                    opts,
                    under_mask,
                    out,
                    depth + 1,
                );
            }
        }
        Expression::Function(f) => {
            let child_mask = mask_here || is_mask_name(&f.name);
            for e in &f.args {
                walk_columns(e, scope, subcols, dialect, opts, child_mask, out, depth + 1);
            }
        }
        Expression::Anonymous(f) => {
            let child_mask = mask_here || anonymous_is_mask(f);
            for e in &f.expressions {
                walk_columns(e, scope, subcols, dialect, opts, child_mask, out, depth + 1);
            }
        }
        Expression::Case(c) => {
            if let Some(op) = &c.operand {
                walk_columns(
                    op,
                    scope,
                    subcols,
                    dialect,
                    opts,
                    under_mask,
                    out,
                    depth + 1,
                );
            }
            for (cond, res) in &c.whens {
                walk_columns(
                    cond,
                    scope,
                    subcols,
                    dialect,
                    opts,
                    under_mask,
                    out,
                    depth + 1,
                );
                walk_columns(
                    res,
                    scope,
                    subcols,
                    dialect,
                    opts,
                    under_mask,
                    out,
                    depth + 1,
                );
            }
            if let Some(el) = &c.else_ {
                walk_columns(
                    el,
                    scope,
                    subcols,
                    dialect,
                    opts,
                    under_mask,
                    out,
                    depth + 1,
                );
            }
        }
        Expression::Cast(c) | Expression::TryCast(c) | Expression::SafeCast(c) => {
            walk_columns(
                &c.this,
                scope,
                subcols,
                dialect,
                opts,
                mask_here,
                out,
                depth + 1,
            );
            if let Some(def) = &c.default {
                walk_columns(
                    def,
                    scope,
                    subcols,
                    dialect,
                    opts,
                    under_mask,
                    out,
                    depth + 1,
                );
            }
        }
        Expression::WindowFunction(wf) => {
            walk_columns(
                &wf.this,
                scope,
                subcols,
                dialect,
                opts,
                mask_here,
                out,
                depth + 1,
            );
            for p in &wf.over.partition_by {
                walk_columns(p, scope, subcols, dialect, opts, under_mask, out, depth + 1);
            }
            for o in &wf.over.order_by {
                walk_columns(
                    &o.this,
                    scope,
                    subcols,
                    dialect,
                    opts,
                    under_mask,
                    out,
                    depth + 1,
                );
            }
            if let Some(keep) = &wf.keep {
                for o in &keep.order_by {
                    walk_columns(
                        &o.this,
                        scope,
                        subcols,
                        dialect,
                        opts,
                        under_mask,
                        out,
                        depth + 1,
                    );
                }
            }
        }
        Expression::Window(ws) => {
            for p in &ws.partition_by {
                walk_columns(p, scope, subcols, dialect, opts, under_mask, out, depth + 1);
            }
            for o in &ws.order_by {
                walk_columns(
                    &o.this,
                    scope,
                    subcols,
                    dialect,
                    opts,
                    under_mask,
                    out,
                    depth + 1,
                );
            }
        }
        Expression::Ordered(o) => {
            walk_columns(
                &o.this,
                scope,
                subcols,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
        }
        Expression::In(in_expr) => {
            walk_columns(
                &in_expr.this,
                scope,
                subcols,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
            for e in &in_expr.expressions {
                walk_columns(e, scope, subcols, dialect, opts, under_mask, out, depth + 1);
            }
            if let Some(q) = &in_expr.query {
                walk_correlated_query(q, scope, subcols, dialect, opts, under_mask, out, depth + 1);
            }
            if let Some(u) = &in_expr.unnest {
                walk_columns(u, scope, subcols, dialect, opts, under_mask, out, depth + 1);
            }
        }
        Expression::Between(b) => {
            walk_columns(
                &b.this,
                scope,
                subcols,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
            walk_columns(
                &b.low,
                scope,
                subcols,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
            walk_columns(
                &b.high,
                scope,
                subcols,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
        }
        Expression::Exists(ex) => {
            walk_correlated_query(
                &ex.this,
                scope,
                subcols,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
        }
        Expression::Subquery(sq) => {
            walk_correlated_query(
                &sq.this,
                scope,
                subcols,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
        }
        Expression::Select(_)
        | Expression::Union(_)
        | Expression::Intersect(_)
        | Expression::Except(_) => {
            walk_correlated_query(
                expr,
                scope,
                subcols,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
        }
        Expression::Where(w) => {
            walk_columns(
                &w.this,
                scope,
                subcols,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
        }
        Expression::Filter(f) => {
            walk_columns(
                &f.this,
                scope,
                subcols,
                dialect,
                opts,
                mask_here,
                out,
                depth + 1,
            );
            walk_columns(
                &f.expression,
                scope,
                subcols,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
        }
        Expression::Tuple(t) => {
            for e in &t.expressions {
                walk_columns(e, scope, subcols, dialect, opts, under_mask, out, depth + 1);
            }
        }
        Expression::Eq(b)
        | Expression::Neq(b)
        | Expression::Gt(b)
        | Expression::Gte(b)
        | Expression::Lt(b)
        | Expression::Lte(b)
        | Expression::And(b)
        | Expression::Or(b)
        | Expression::Add(b)
        | Expression::Sub(b)
        | Expression::Mul(b)
        | Expression::Div(b)
        | Expression::Mod(b) => {
            walk_columns(
                &b.left,
                scope,
                subcols,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
            walk_columns(
                &b.right,
                scope,
                subcols,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
        }
        Expression::Like(b) | Expression::ILike(b) => {
            walk_columns(
                &b.left,
                scope,
                subcols,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
            walk_columns(
                &b.right,
                scope,
                subcols,
                dialect,
                opts,
                under_mask,
                out,
                depth + 1,
            );
        }
        Expression::Not(u) | Expression::Neg(u) | Expression::BitwiseNot(u) => walk_columns(
            &u.this,
            scope,
            subcols,
            dialect,
            opts,
            under_mask,
            out,
            depth + 1,
        ),
        Expression::Paren(p) => walk_columns(
            &p.this,
            scope,
            subcols,
            dialect,
            opts,
            under_mask,
            out,
            depth + 1,
        ),
        Expression::IsNull(n) => walk_columns(
            &n.this,
            scope,
            subcols,
            dialect,
            opts,
            under_mask,
            out,
            depth + 1,
        ),
        Expression::Literal(_) | Expression::Null(_) | Expression::Boolean(_) => {}
        other => {
            // Generic AST-complete fallback so scalar functions (UPPER, LOWER, TRIM,
            // SUBSTRING, EXTRACT, NULLIF, ROUND, JSON_EXTRACT, etc.) never silently drop
            // column references while nested subqueries keep their own scope.
            for node in other.dfs().skip(1) {
                let inside_inner_query = find_ancestor(other, node, |a| {
                    !std::ptr::eq(a, other)
                        && matches!(
                            a,
                            Expression::Select(_)
                                | Expression::Subquery(_)
                                | Expression::Union(_)
                                | Expression::Intersect(_)
                                | Expression::Except(_)
                        )
                })
                .is_some();
                if inside_inner_query {
                    continue;
                }
                match node {
                    Expression::Select(_)
                    | Expression::Subquery(_)
                    | Expression::Union(_)
                    | Expression::Intersect(_)
                    | Expression::Except(_) => {
                        walk_correlated_query(
                            node,
                            scope,
                            subcols,
                            dialect,
                            opts,
                            mask_here,
                            out,
                            depth + 1,
                        );
                    }
                    Expression::Column(c) => {
                        let ancestor_masked = find_ancestor(other, node, is_masking_node).is_some();
                        out.extend(resolve_column(
                            c,
                            scope,
                            subcols,
                            dialect,
                            mask_here || ancestor_masked,
                        ));
                    }
                    _ => {}
                }
            }
        }
    }
}

fn is_mask_name(name: &str) -> bool {
    let u = name.to_ascii_uppercase();
    matches!(
        u.as_str(),
        "MD5" | "SHA" | "SHA1" | "SHA256" | "SHA512" | "HASH" | "CRYPT" | "ENCRYPT" | "MASK"
    ) || u.contains("MASK")
}

fn anonymous_is_mask(a: &polyglot_sql::expressions::Anonymous) -> bool {
    // Anonymous.this often holds the function name as a bare identifier/literal-like node.
    match a.this.as_ref() {
        Expression::Column(c) => is_mask_name(&c.name.name),
        Expression::Anonymous(inner) => anonymous_is_mask(inner),
        other => {
            // Fallback: check Display/Debug-free by matching Identifier via Column only.
            let _ = other;
            false
        }
    }
}

fn is_masking_node(expr: &Expression) -> bool {
    match expr {
        Expression::Function(f) => is_mask_name(&f.name),
        Expression::Anonymous(a) => anonymous_is_mask(a),
        Expression::Alias(a) => is_masking_node(&a.this),
        _ => false,
    }
}

fn indirect_edge(src_t: &str, src_c: &str, tgt_t: &str, tgt_c: &str, relation: &str) -> ColumnEdge {
    ColumnEdge {
        source_table: src_t.into(),
        source_column: src_c.into(),
        target_table: tgt_t.into(),
        target_column: tgt_c.into(),
        dependency_type: DependencyType::Indirect,
        relation: relation.into(),
        transform_expr: None,
        masking_applied: false,
        source_table_as_written: None,
        target_table_as_written: None,
    }
}

fn dedupe_edges(edges: Vec<ColumnEdge>) -> Vec<ColumnEdge> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for e in edges {
        let key = format!(
            "{}|{}|{}|{}|{:?}|{}|{}",
            e.source_table,
            e.source_column,
            e.target_table,
            e.target_column,
            e.dependency_type,
            e.relation,
            e.masking_applied
        );
        if seen.insert(key) {
            out.push(e);
        }
    }
    out
}

fn fqn_to_qualified(fqn: &str) -> QualifiedName {
    QualifiedName {
        parts: fqn
            .split('.')
            .map(|p| Ident {
                name: p.to_string(),
                quoted: false,
            })
            .collect(),
    }
}
