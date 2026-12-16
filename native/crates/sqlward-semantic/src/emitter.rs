//! `DialectEmitter` extension trait and default OSS emitters (`postgres`, `duckdb`, `mysql`).

use crate::planner::{CteDefinition, JoinStep};
use crate::types::{AggregationKind, SortDirection, TimeGrain};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectItem {
    pub expr_sql: String,
    pub alias: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderByItem {
    pub expr_sql: String,
    pub direction: SortDirection,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicalQueryPlan {
    pub ctes: Vec<CteDefinition>,
    pub select_items: Vec<SelectItem>,
    pub from_relation: String,
    pub from_alias: String,
    pub joins: Vec<JoinStep>,
    pub where_predicates: Vec<String>,
    pub group_by: Vec<String>,
    pub having_predicates: Vec<String>,
    pub order_by: Vec<OrderByItem>,
    pub limit: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoStageWeightedQueryPlan {
    pub hoisted_ctes: Vec<CteDefinition>,
    pub unit_cte_name: String,
    pub unit_cte_alias: String,
    pub inner_query: LogicalQueryPlan,
    pub outer_select_items: Vec<SelectItem>,
    pub outer_group_by: Vec<String>,
    pub outer_order_by: Vec<OrderByItem>,
    pub limit: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactCtePlan {
    pub cte_name: String,
    pub alias: String,
    pub query: LogicalQueryPlan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiFactQueryPlan {
    pub hoisted_ctes: Vec<CteDefinition>,
    pub fact_ctes: Vec<FactCtePlan>,
    pub spine_dim_aliases: Vec<String>,
    pub outer_select_items: Vec<SelectItem>,
    pub outer_order_by: Vec<OrderByItem>,
    pub limit: Option<u64>,
}

/// Extension trait for dialect-specific SQL emission (identifier quoting, safe division,
/// time-grain truncation, and full query rendering).
pub trait DialectEmitter: Send + Sync {
    fn dialect_name(&self) -> &'static str;
    fn quote_ident(&self, ident: &str) -> String;
    fn render_safe_divide(&self, numerator_sql: &str, denominator_sql: &str) -> String;
    fn render_time_grain(&self, expr_sql: &str, grain: TimeGrain) -> String;

    fn render_null_safe_eq(&self, lhs: &str, rhs: &str) -> String {
        format!("{lhs} IS NOT DISTINCT FROM {rhs}")
    }

    fn render_param_placeholder(&self, index: usize) -> String {
        format!("${index}")
    }

    fn render_filtered_aggregate(
        &self,
        agg: AggregationKind,
        expr_sql: &str,
        filter_pred_sql: Option<&str>,
    ) -> String {
        let base = match agg {
            AggregationKind::Sum => format!("SUM({expr_sql})"),
            AggregationKind::Count => format!("COUNT({expr_sql})"),
            AggregationKind::CountDistinct => format!("COUNT(DISTINCT {expr_sql})"),
            AggregationKind::Avg => format!("AVG({expr_sql})"),
            AggregationKind::Min => format!("MIN({expr_sql})"),
            AggregationKind::Max => format!("MAX({expr_sql})"),
        };
        match filter_pred_sql {
            Some(pred) => format!("{base} FILTER (WHERE {pred})"),
            None => base,
        }
    }

    fn emit_multi_fact_query(&self, plan: &MultiFactQueryPlan) -> Result<String, String> {
        let mut cte_clauses: Vec<String> = Vec::new();
        for c in &plan.hoisted_ctes {
            cte_clauses.push(format!(
                "{} AS ({})",
                self.quote_ident(&c.cte_name),
                c.sql.trim()
            ));
        }
        for fc in &plan.fact_ctes {
            let inner_sql = self.emit_query(&fc.query)?;
            cte_clauses.push(format!(
                "{} AS ({inner_sql})",
                self.quote_ident(&fc.cte_name)
            ));
        }

        let has_dims = !plan.spine_dim_aliases.is_empty();
        if has_dims {
            let dim_cols = plan
                .spine_dim_aliases
                .iter()
                .map(|d| self.quote_ident(d))
                .collect::<Vec<_>>()
                .join(", ");
            let union_parts: Vec<String> = plan
                .fact_ctes
                .iter()
                .map(|fc| format!("SELECT {dim_cols} FROM {}", self.quote_ident(&fc.cte_name)))
                .collect();
            cte_clauses.push(format!(
                "{} AS ({})",
                self.quote_ident("sw_spine"),
                union_parts.join(" UNION ")
            ));
        }

        let mut out = String::new();
        out.push_str("WITH ");
        out.push_str(&cte_clauses.join(", "));
        out.push(' ');

        let select_list: Vec<String> = plan
            .outer_select_items
            .iter()
            .map(|item| format!("{} AS {}", item.expr_sql, self.quote_ident(&item.alias)))
            .collect();
        out.push_str("SELECT ");
        out.push_str(&select_list.join(", "));

        if has_dims {
            out.push_str(&format!(" FROM {} AS s", self.quote_ident("sw_spine")));
            for fc in &plan.fact_ctes {
                let on_parts: Vec<String> = plan
                    .spine_dim_aliases
                    .iter()
                    .map(|d| {
                        let qd = self.quote_ident(d);
                        self.render_null_safe_eq(&format!("s.{qd}"), &format!("{}.{qd}", fc.alias))
                    })
                    .collect();
                out.push_str(&format!(
                    " LEFT JOIN {} AS {} ON {}",
                    self.quote_ident(&fc.cte_name),
                    fc.alias,
                    on_parts.join(" AND ")
                ));
            }
        } else if let Some((first, rest)) = plan.fact_ctes.split_first() {
            out.push_str(&format!(
                " FROM {} AS {}",
                self.quote_ident(&first.cte_name),
                first.alias
            ));
            for fc in rest {
                out.push_str(&format!(
                    " CROSS JOIN {} AS {}",
                    self.quote_ident(&fc.cte_name),
                    fc.alias
                ));
            }
        }

        if !plan.outer_order_by.is_empty() {
            let ord: Vec<String> = plan
                .outer_order_by
                .iter()
                .map(|o| format!("{} {}", o.expr_sql, o.direction.as_sql()))
                .collect();
            out.push_str(" ORDER BY ");
            out.push_str(&ord.join(", "));
        }

        if let Some(limit) = plan.limit {
            out.push_str(&format!(" LIMIT {limit}"));
        }

        Ok(out)
    }

    fn emit_two_stage_weighted_query(
        &self,
        plan: &TwoStageWeightedQueryPlan,
    ) -> Result<String, String> {
        let mut cte_clauses: Vec<String> = Vec::new();
        for c in &plan.hoisted_ctes {
            cte_clauses.push(format!(
                "{} AS ({})",
                self.quote_ident(&c.cte_name),
                c.sql.trim()
            ));
        }
        let inner_sql = self.emit_query(&plan.inner_query)?;
        cte_clauses.push(format!(
            "{} AS ({inner_sql})",
            self.quote_ident(&plan.unit_cte_name)
        ));

        let mut out = String::new();
        out.push_str("WITH ");
        out.push_str(&cte_clauses.join(", "));
        out.push(' ');

        let select_list: Vec<String> = plan
            .outer_select_items
            .iter()
            .map(|item| format!("{} AS {}", item.expr_sql, self.quote_ident(&item.alias)))
            .collect();
        out.push_str("SELECT ");
        out.push_str(&select_list.join(", "));
        out.push_str(&format!(
            " FROM {} AS {}",
            self.quote_ident(&plan.unit_cte_name),
            plan.unit_cte_alias
        ));

        if !plan.outer_group_by.is_empty() {
            out.push_str(" GROUP BY ");
            out.push_str(&plan.outer_group_by.join(", "));
        }

        if !plan.outer_order_by.is_empty() {
            let ord: Vec<String> = plan
                .outer_order_by
                .iter()
                .map(|o| format!("{} {}", o.expr_sql, o.direction.as_sql()))
                .collect();
            out.push_str(" ORDER BY ");
            out.push_str(&ord.join(", "));
        }

        if let Some(limit) = plan.limit {
            out.push_str(&format!(" LIMIT {limit}"));
        }

        Ok(out)
    }

    fn quote_relation(&self, relation: &str) -> String {
        relation
            .split('.')
            .map(|part| self.quote_ident(part))
            .collect::<Vec<_>>()
            .join(".")
    }

    fn emit_query(&self, plan: &LogicalQueryPlan) -> Result<String, String> {
        let mut out = String::new();

        if !plan.ctes.is_empty() {
            let cte_clauses: Vec<String> = plan
                .ctes
                .iter()
                .map(|c| format!("{} AS ({})", self.quote_ident(&c.cte_name), c.sql.trim()))
                .collect();
            out.push_str("WITH ");
            out.push_str(&cte_clauses.join(", "));
            out.push(' ');
        }

        let select_list: Vec<String> = plan
            .select_items
            .iter()
            .map(|item| format!("{} AS {}", item.expr_sql, self.quote_ident(&item.alias)))
            .collect();
        out.push_str("SELECT ");
        out.push_str(&select_list.join(", "));

        out.push_str(&format!(
            " FROM {} AS {}",
            self.quote_relation(&plan.from_relation),
            plan.from_alias
        ));

        for join in &plan.joins {
            let on_parts: Vec<String> = join
                .on_conditions
                .iter()
                .map(|(lcol, rcol)| {
                    format!(
                        "{}.{} = {}.{}",
                        join.from_alias,
                        self.quote_ident(lcol),
                        join.to_alias,
                        self.quote_ident(rcol)
                    )
                })
                .collect();
            out.push_str(&format!(
                " {} {} AS {} ON {}",
                join.join_type.as_sql(),
                self.quote_relation(&join.target_sql_relation),
                join.to_alias,
                on_parts.join(" AND ")
            ));
        }

        if !plan.where_predicates.is_empty() {
            out.push_str(" WHERE ");
            out.push_str(&plan.where_predicates.join(" AND "));
        }

        if !plan.group_by.is_empty() {
            out.push_str(" GROUP BY ");
            out.push_str(&plan.group_by.join(", "));
        }

        if !plan.having_predicates.is_empty() {
            out.push_str(" HAVING ");
            out.push_str(&plan.having_predicates.join(" AND "));
        }

        if !plan.order_by.is_empty() {
            let ord: Vec<String> = plan
                .order_by
                .iter()
                .map(|o| format!("{} {}", o.expr_sql, o.direction.as_sql()))
                .collect();
            out.push_str(" ORDER BY ");
            out.push_str(&ord.join(", "));
        }

        if let Some(limit) = plan.limit {
            out.push_str(&format!(" LIMIT {limit}"));
        }

        Ok(out)
    }
}

fn needs_quoting(ident: &str) -> bool {
    let mut chars = ident.chars();
    let Some(first) = chars.next() else {
        return true;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return true;
    }
    !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn quote_double(ident: &str) -> String {
    if !needs_quoting(ident) {
        ident.to_string()
    } else {
        format!("\"{}\"", ident.replace('"', "\"\""))
    }
}

fn quote_backtick(ident: &str) -> String {
    if !needs_quoting(ident) {
        ident.to_string()
    } else {
        format!("`{}`", ident.replace('`', "``"))
    }
}

fn time_grain_keyword(grain: TimeGrain) -> &'static str {
    match grain {
        TimeGrain::Day => "day",
        TimeGrain::Week => "week",
        TimeGrain::Month => "month",
        TimeGrain::Quarter => "quarter",
        TimeGrain::Year => "year",
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PostgresEmitter;

impl DialectEmitter for PostgresEmitter {
    fn dialect_name(&self) -> &'static str {
        "postgres"
    }

    fn quote_ident(&self, ident: &str) -> String {
        quote_double(ident)
    }

    fn render_safe_divide(&self, numerator_sql: &str, denominator_sql: &str) -> String {
        format!(
            "CAST({numerator_sql} AS DOUBLE PRECISION) / NULLIF(CAST({denominator_sql} AS DOUBLE PRECISION), 0)"
        )
    }

    fn render_time_grain(&self, expr_sql: &str, grain: TimeGrain) -> String {
        format!("DATE_TRUNC('{}', {expr_sql})", time_grain_keyword(grain))
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct DuckDbEmitter;

impl DialectEmitter for DuckDbEmitter {
    fn dialect_name(&self) -> &'static str {
        "duckdb"
    }

    fn quote_ident(&self, ident: &str) -> String {
        quote_double(ident)
    }

    fn render_safe_divide(&self, numerator_sql: &str, denominator_sql: &str) -> String {
        format!("CAST({numerator_sql} AS DOUBLE) / NULLIF(CAST({denominator_sql} AS DOUBLE), 0)")
    }

    fn render_time_grain(&self, expr_sql: &str, grain: TimeGrain) -> String {
        format!("DATE_TRUNC('{}', {expr_sql})", time_grain_keyword(grain))
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct MySqlEmitter;

impl DialectEmitter for MySqlEmitter {
    fn dialect_name(&self) -> &'static str {
        "mysql"
    }

    fn render_null_safe_eq(&self, lhs: &str, rhs: &str) -> String {
        format!("{lhs} <=> {rhs}")
    }

    fn render_param_placeholder(&self, _index: usize) -> String {
        "?".to_string()
    }

    fn render_filtered_aggregate(
        &self,
        agg: AggregationKind,
        expr_sql: &str,
        filter_pred_sql: Option<&str>,
    ) -> String {
        let inner = match filter_pred_sql {
            Some(pred) => format!("CASE WHEN {pred} THEN {expr_sql} END"),
            None => expr_sql.to_string(),
        };
        match agg {
            AggregationKind::Sum => format!("SUM({inner})"),
            AggregationKind::Count => format!("COUNT({inner})"),
            AggregationKind::CountDistinct => format!("COUNT(DISTINCT {inner})"),
            AggregationKind::Avg => format!("AVG({inner})"),
            AggregationKind::Min => format!("MIN({inner})"),
            AggregationKind::Max => format!("MAX({inner})"),
        }
    }

    fn quote_ident(&self, ident: &str) -> String {
        quote_backtick(ident)
    }

    fn render_safe_divide(&self, numerator_sql: &str, denominator_sql: &str) -> String {
        format!("CAST({numerator_sql} AS DOUBLE) / NULLIF(CAST({denominator_sql} AS DOUBLE), 0)")
    }

    fn render_time_grain(&self, expr_sql: &str, grain: TimeGrain) -> String {
        match grain {
            TimeGrain::Day => format!("DATE({expr_sql})"),
            TimeGrain::Week => {
                format!("STR_TO_DATE(DATE_FORMAT({expr_sql}, '%x%v Monday'), '%x%v %W')")
            }
            TimeGrain::Month => format!("DATE_FORMAT({expr_sql}, '%Y-%m-01')"),
            TimeGrain::Quarter => format!("CONCAT(YEAR({expr_sql}), '-Q', QUARTER({expr_sql}))"),
            TimeGrain::Year => format!("DATE_FORMAT({expr_sql}, '%Y-01-01')"),
        }
    }
}

pub fn default_emitter(dialect: &str) -> Option<Box<dyn DialectEmitter>> {
    match dialect.trim().to_ascii_lowercase().as_str() {
        "postgres" | "postgresql" | "pg" => Some(Box::new(PostgresEmitter)),
        "duckdb" => Some(Box::new(DuckDbEmitter)),
        "mysql" => Some(Box::new(MySqlEmitter)),
        _ => None,
    }
}
