//! Bounded, offline AST facts for the question-answering review contract.
use crate::{fold_ident, parse_expressions_bounded};
use polyglot_sql::expressions::{Column, Identifier, Join, JoinKind};
use polyglot_sql::traversal::{transform_all, ExpressionWalk};
use polyglot_sql::Expression;
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueryRequest {
    sql: String,
    dialect: String,
    reference_sql: Option<String>,
}

fn identifier(id: &Identifier, dialect: &str) -> String {
    fold_ident(&id.name, dialect, id.quoted).expect("validated dialect")
}

fn column_fact(col: &Column, dialect: &str) -> Value {
    json!({"column": identifier(&col.name, dialect),
        "qualifier": col.table.as_ref().map(|t| identifier(t, dialect)),
        "span": col.span.as_ref().map(|s| [s.start, s.end])})
}

fn join_fact(join: &Join, dialect: &str) -> Value {
    let keys = match &join.on {
        Some(Expression::Eq(eq)) => match (&eq.left, &eq.right) {
            (Expression::Column(a), Expression::Column(b)) => {
                Some([column_fact(a, dialect), column_fact(b, dialect)])
            }
            _ => None,
        },
        _ => None,
    };
    json!({"keys":keys,"cross": matches!(join.kind,JoinKind::Cross)
        || (join.on.is_none() && join.using.is_empty() && matches!(join.kind,JoinKind::Inner)),
        "multiplyingKind": matches!(join.kind, JoinKind::Inner | JoinKind::Left | JoinKind::Right | JoinKind::Full)})
}

fn guaranteed_filter_columns(expr: &Expression, dialect: &str, out: &mut Vec<Value>) {
    match expr {
        Expression::And(and) => {
            guaranteed_filter_columns(&and.left, dialect, out);
            guaranteed_filter_columns(&and.right, dialect, out);
        }
        Expression::Eq(op)
        | Expression::Gt(op)
        | Expression::Gte(op)
        | Expression::Lt(op)
        | Expression::Lte(op) => {
            for (key, value) in [(&op.left, &op.right), (&op.right, &op.left)] {
                if let (
                    Expression::Column(c),
                    Expression::Literal(_) | Expression::Placeholder(_),
                ) = (key, value)
                {
                    out.push(column_fact(c, dialect));
                }
            }
        }
        _ => {}
    }
}

// Keep the exact source SQL alongside machine-readable clause descriptions. Unknown
// shapes retain their typed AST instead of being guessed or re-emitted as SQL.
fn render(expr: &Expression) -> Result<String, String> {
    match expr {
        Expression::Column(_) | Expression::Star(_) | Expression::Literal(_) => {
            Ok(expr.to_string())
        }
        Expression::Sum(a) => Ok(format!(
            "SUM({}{})",
            if a.distinct { "DISTINCT " } else { "" },
            render(&a.this)?
        )),
        Expression::Count(a) => Ok(format!(
            "COUNT({}{})",
            if a.distinct { "DISTINCT " } else { "" },
            a.this
                .as_ref()
                .map(render)
                .transpose()?
                .unwrap_or_else(|| "*".into())
        )),
        _ => serde_json::to_string(expr).map_err(|e| e.to_string()),
    }
}

/// Rewrites table aliases and column qualifiers to a canonical, alias-free form so that
/// `a.x FROM t a`, `t.x FROM t` and `x FROM t` compare equal. Only applied to a single flat
/// SELECT whose tables are all distinct; anything else is returned unchanged (conservative).
fn normalize(ast: &Expression, dialect: &str) -> Result<Expression, String> {
    let mut selects = 0;
    let mut tables: Vec<(String, Identifier)> = Vec::new();
    for expr in ast.dfs() {
        match expr {
            Expression::Select(s) => {
                selects += 1;
                if s.with.is_some() {
                    selects += 1;
                }
            }
            Expression::Table(t) => tables.push((
                identifier(t.alias.as_ref().unwrap_or(&t.name), dialect),
                t.name.clone(),
            )),
            _ => {}
        }
    }
    let mut names: Vec<String> = tables.iter().map(|(_, n)| identifier(n, dialect)).collect();
    names.sort();
    let distinct = names.windows(2).all(|w| w[0] != w[1]);
    if selects != 1 || tables.is_empty() || !distinct {
        return Ok(ast.clone());
    }
    let single = tables.len() == 1;
    transform_all(ast.clone(), &|expr| match expr {
        Expression::Column(mut c) => {
            if let Some(q) = c.table.as_ref().map(|t| identifier(t, dialect)) {
                if let Some((_, name)) = tables.iter().find(|(qualifier, _)| *qualifier == q) {
                    c.table = if single { None } else { Some(name.clone()) };
                }
            }
            Ok(Expression::Column(c))
        }
        Expression::Table(mut t) => {
            t.alias = None;
            t.alias_explicit_as = false;
            Ok(Expression::Table(t))
        }
        other => Ok(other),
    })
    .map_err(|e| e.to_string())
}

pub fn query_facts(req: &QueryRequest) -> Result<Value, String> {
    let dialect = &req.dialect;

    let statements =
        parse_expressions_bounded(&req.sql, dialect, 65536, 4096, 64).map_err(|e| e.to_string())?;
    let [ast @ Expression::Select(select)] = statements.as_slice() else {
        return Err("Expected one SELECT statement".into());
    };
    if select.into.is_some() || !select.locks.is_empty() {
        return Err("Expected a query without INTO or locking".into());
    }
    let same_definition = req
        .reference_sql
        .as_ref()
        .map(|reference| {
            parse_expressions_bounded(reference, dialect, 65536, 4096, 64)
                .map_err(|e| e.to_string())
                .and_then(|parsed| match (parsed.as_slice(), statements.as_slice()) {
                    ([a], [b]) => Ok(normalize(a, dialect)? == normalize(b, dialect)?),
                    _ => Ok(parsed == statements),
                })
        })
        .transpose()?;
    let mut tables = Vec::new();
    let mut columns = Vec::new();
    let mut joins = Vec::new();
    let mut selects = 0;
    for expr in ast.dfs() {
        match expr {
            Expression::Select(s) => {
                selects += 1;
                joins.extend(s.joins.iter().map(|j| join_fact(j, dialect)));
            }
            Expression::JoinedTable(t) => {
                joins.extend(t.joins.iter().map(|j| join_fact(j, dialect)))
            }
            Expression::Table(t) => {
                let parts: Vec<_> = t
                    .catalog
                    .iter()
                    .chain(t.schema.iter())
                    .chain([&t.name])
                    .map(|id| identifier(id, dialect))
                    .collect();
                tables.push(json!({"name":parts.join("."),"qualifier":identifier(t.alias.as_ref().unwrap_or(&t.name),dialect)}));
            }
            Expression::Column(c) => columns.push(column_fact(c, dialect)),
            _ => {}
        }
    }
    let mut aggregates = Vec::new();
    for projection in &select.expressions {
        for expr in projection.dfs() {
            let (kind, arg, distinct) = match expr {
                Expression::Sum(s) => ("SUM", Some(&s.this), s.distinct),
                Expression::Count(c) => ("COUNT", c.this.as_ref(), c.distinct),
                _ => continue,
            };
            let cols: Vec<_> = arg
                .into_iter()
                .flat_map(|e| e.dfs())
                .filter_map(|e| match e {
                    Expression::Column(c) => Some(column_fact(c, dialect)),
                    _ => None,
                })
                .collect();
            aggregates
                .push(json!({"kind":kind,"distinct":distinct,"columns":cols,"sql":render(expr)?}));
        }
    }
    let mut filter_keys = Vec::new();
    if let Some(w) = &select.where_clause {
        guaranteed_filter_columns(&w.this, dialect, &mut filter_keys);
    }
    let groups = select
        .group_by
        .as_ref()
        .map(|g| {
            g.expressions
                .iter()
                .map(render)
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_default();
    let norm = normalize(ast, dialect)?;
    let Expression::Select(nsel) = &norm else {
        return Err("Expected one SELECT statement".into());
    };
    let norm_projections = nsel
        .expressions
        .iter()
        .map(render)
        .collect::<Result<Vec<_>, _>>()?;
    let norm_predicate = nsel
        .where_clause
        .as_ref()
        .map(|w| render(&w.this))
        .transpose()?;
    let norm_groups = nsel
        .group_by
        .as_ref()
        .map(|g| {
            g.expressions
                .iter()
                .map(render)
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_default();
    Ok(
        json!({"sameDefinition":same_definition,"sourceSql":req.sql, "tables":tables,"columns":columns,"joins":joins,
        "multipleFrom":select.from.as_ref().is_some_and(|f|f.expressions.len()>1),
        "nested":selects>1 || select.with.is_some(),"aggregates":aggregates,"groupBy":groups,
        "projections":select.expressions.iter().map(render).collect::<Result<Vec<_>,_>>()?,
        "predicate":select.where_clause.as_ref().map(|w|render(&w.this)).transpose()?,
        "filterKeys":filter_keys,
        "normProjections":norm_projections,"normPredicate":norm_predicate,"normGroupBy":norm_groups}),
    )
}
