//! `MultiFactCtePlanner`: Split-Aggregate-Stitch Chasm-Trap CTE planner.
//!
//! Safely compiles queries spanning 2+ distinct fact tables by:
//! 1. Partitioning requested metrics (including cross-fact `DERIVED` ratios) into fact clusters.
//! 2. Verifying every requested dimension is safely reachable (`1:1` / `N:1`) from ALL fact clusters
//!    (`NON_CONFORMED_DIMENSION` with conformed intersection suggestions otherwise).
//! 3. Pushing conformed filters to all fact CTEs and fact-local filters to their owning fact CTE
//!    (`AMBIGUOUS_MULTI_FACT_FILTER` when ambiguous).
//! 4. Pre-aggregating each fact cluster into `sw_fact_i` and stitching via a deduplicated
//!    `sw_spine` CTE (`UNION`) + `LEFT JOIN` with dialect-specific NULL-safe equality.

use crate::compiler::{
    compile_semantic_query_with, error_result, finalize_compiled_sql, primary_mapping,
    render_filter_predicate, render_formula_expr, render_mapping_expr, render_metric_expr,
    render_min_records_having, resolve_dimension_aliases, validate_semantic_query, ParamAllocator,
    PreparedSemanticSnapshot,
};
use crate::emitter::{
    DialectEmitter, FactCtePlan, LogicalQueryPlan, MultiFactQueryPlan, OrderByItem, SelectItem,
};
use crate::planner::{CteDefinition, JoinPlanner, StarJoinPlanner};
use crate::types::{
    AggregationKind, CompileOptions, CompileSemanticResult, FilterRequest, MetricKind, ObjectType,
    PlanSummary, SemanticDiagnostic, SemanticQuery, WeightingMode,
};
use serde_json::json;
use sqlward_policy::m6_policy::TrustedPrincipal;
use sqlward_semantic_core::formula::parse_metric_formula;
use std::collections::{BTreeMap, BTreeSet};

/// Multi-fact Split-Aggregate-Stitch CTE planner (prevents `1:N` / `N:M` Chasm-Trap fan-out).
#[derive(Debug, Default, Clone, Copy)]
pub struct MultiFactCtePlanner;

impl MultiFactCtePlanner {
    pub fn compile(
        &self,
        snapshot: &PreparedSemanticSnapshot,
        query: &SemanticQuery,
        principal: Option<&TrustedPrincipal>,
        emitter: &dyn DialectEmitter,
    ) -> CompileSemanticResult {
        self.compile_with_options(
            snapshot,
            query,
            principal,
            emitter,
            &CompileOptions::default(),
        )
    }

    pub fn compile_with_options(
        &self,
        snapshot: &PreparedSemanticSnapshot,
        query: &SemanticQuery,
        principal: Option<&TrustedPrincipal>,
        emitter: &dyn DialectEmitter,
        options: &CompileOptions,
    ) -> CompileSemanticResult {
        let dialect = emitter.dialect_name().to_string();

        // 1. Validate SemanticQuery against OntologySnapshot
        if let Err(diags) = validate_semantic_query(snapshot, query) {
            return error_result(&dialect, diags);
        }

        // 2. Expand all requested metrics into base metrics and cluster by fact logicalTableId
        let mut used_object_codes: BTreeSet<String> = BTreeSet::new();
        let mut base_metrics_by_fact: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut seen_base_metrics: BTreeSet<String> = BTreeSet::new();

        for m_code in &query.metrics {
            if let Err(diags) = expand_metric_to_fact_clusters(
                snapshot,
                m_code,
                &mut base_metrics_by_fact,
                &mut seen_base_metrics,
                &mut used_object_codes,
                &mut BTreeSet::new(),
            ) {
                return error_result(&dialect, diags);
            }
        }

        // Single-fact or dimension-only query: delegate directly to StarJoinPlanner
        if base_metrics_by_fact.len() <= 1 {
            return compile_semantic_query_with(
                snapshot,
                query,
                principal,
                &StarJoinPlanner,
                emitter,
            );
        }

        // Fail closed if any expanded base metric requires EQUAL_PER_ENTITY two-stage rollup
        // across a coarser grain than its unitKeyObjectCode.
        for bm in &seen_base_metrics {
            if let Some(obj) = snapshot.objects.get(bm) {
                if let Some(w) = &obj.spec.weighting {
                    if w.mode == WeightingMode::EqualPerEntity {
                        let unit_code = w.unit_key_object_code.as_deref().unwrap_or("");
                        let grouped_at_unit = query
                            .dimensions
                            .iter()
                            .any(|d| d.object_code == unit_code && d.time_grain.is_none());
                        if !grouped_at_unit {
                            return error_result(
                                &dialect,
                                vec![SemanticDiagnostic::error(
                                    "MIXED_WEIGHTING_UNITS_UNSUPPORTED",
                                    format!(
                                        "EQUAL_PER_ENTITY metric `{bm}` (unitKey `{unit_code}`) cannot be rolled up coarser than unit grain in MULTI_FACT_CTE mode"
                                    ),
                                )
                                .with_object(bm)],
                            );
                        }
                    }
                }
            }
        }

        let fact_tables: Vec<String> = base_metrics_by_fact.keys().cloned().collect();
        let star = StarJoinPlanner;

        // 3. Conformed dimension reachability check across ALL fact clusters
        let mut dim_tables: Vec<String> = Vec::new();
        for dim in &query.dimensions {
            used_object_codes.insert(dim.object_code.clone());
            let Some(mapping) = primary_mapping(snapshot, &dim.object_code) else {
                return error_result(
                    &dialect,
                    vec![SemanticDiagnostic::error(
                        "UNMAPPED_SEMANTIC_OBJECT",
                        format!("Dimension `{}` has no mapping", dim.object_code),
                    )
                    .with_object(&dim.object_code)],
                );
            };
            let dim_lt = mapping.logical_table_id.clone();
            let mut unreachable_from = Vec::new();
            for fact_lt in &fact_tables {
                if star
                    .plan(
                        snapshot,
                        std::slice::from_ref(fact_lt),
                        &[fact_lt.clone(), dim_lt.clone()],
                    )
                    .is_err()
                {
                    unreachable_from.push(fact_lt.clone());
                }
            }
            if !unreachable_from.is_empty() {
                let suggestions = conformed_dimension_suggestions(snapshot, &fact_tables);
                return error_result(
                    &dialect,
                    vec![SemanticDiagnostic::error(
                        "NON_CONFORMED_DIMENSION",
                        format!(
                            "Dimension `{}` is not safely reachable from all fact tables ({}). Conformed dimensions: {}",
                            dim.object_code,
                            unreachable_from.join(", "),
                            suggestions.join(", ")
                        ),
                    )
                    .with_object(&dim.object_code)
                    .with_suggestions(suggestions)
                    .with_details(json!({
                        "dimension": dim.object_code,
                        "unreachableFromFactTables": unreachable_from,
                        "factTables": fact_tables,
                    }))],
                );
            }
            dim_tables.push(dim_lt);
        }

        // 4. Filter classification & pushdown (conformed -> all, fact-local -> owning, else error)
        let mut filters_by_fact: BTreeMap<String, Vec<FilterRequest>> = fact_tables
            .iter()
            .map(|f| (f.clone(), Vec::new()))
            .collect();

        for flt in &query.filters {
            used_object_codes.insert(flt.object_code.clone());
            let Some(mapping) = primary_mapping(snapshot, &flt.object_code) else {
                return error_result(
                    &dialect,
                    vec![SemanticDiagnostic::error(
                        "UNMAPPED_SEMANTIC_OBJECT",
                        format!("Filter object `{}` has no mapping", flt.object_code),
                    )
                    .with_object(&flt.object_code)],
                );
            };
            let flt_lt = mapping.logical_table_id.clone();
            let mut reachable_facts: Vec<String> = Vec::new();
            for fact_lt in &fact_tables {
                if star
                    .plan(
                        snapshot,
                        std::slice::from_ref(fact_lt),
                        &[fact_lt.clone(), flt_lt.clone()],
                    )
                    .is_ok()
                {
                    reachable_facts.push(fact_lt.clone());
                }
            }

            if reachable_facts.len() == fact_tables.len() {
                // Conformed filter -> push to EVERY fact CTE
                for fact_lt in &fact_tables {
                    filters_by_fact.get_mut(fact_lt).unwrap().push(flt.clone());
                }
            } else if reachable_facts.len() == 1 {
                // Fact-local filter -> push exclusively to owning fact CTE
                filters_by_fact
                    .get_mut(&reachable_facts[0])
                    .unwrap()
                    .push(flt.clone());
            } else {
                return error_result(
                    &dialect,
                    vec![SemanticDiagnostic::error(
                        "AMBIGUOUS_MULTI_FACT_FILTER",
                        format!(
                            "Filter on `{}` is reachable by {}/{} fact tables; filters in MULTI_FACT_CTE mode must be either conformed across all facts or local to a single fact",
                            flt.object_code,
                            reachable_facts.len(),
                            fact_tables.len()
                        ),
                    )
                    .with_object(&flt.object_code)
                    .with_details(json!({
                        "filterObject": flt.object_code,
                        "reachableFactTables": reachable_facts,
                        "allFactTables": fact_tables,
                    }))],
                );
            }
        }

        // 5. Build per-fact pre-aggregation CTEs
        let mut hoisted_ctes: Vec<CteDefinition> = Vec::new();
        let mut hoisted_seen: BTreeSet<String> = BTreeSet::new();
        let mut tables_used: BTreeSet<String> = BTreeSet::new();
        let mut fact_ctes: Vec<FactCtePlan> = Vec::new();
        let mut base_metric_owner: BTreeMap<String, (String, String, AggregationKind)> =
            BTreeMap::new();

        let spine_dim_aliases: Vec<String> = (0..query.dimensions.len())
            .map(|idx| format!("d{idx}"))
            .collect();
        let outer_dim_aliases = match resolve_dimension_aliases(&query.dimensions, &query.metrics) {
            Ok(a) => a,
            Err(diags) => return error_result(&dialect, diags),
        };
        let mut param_alloc = ParamAllocator::new(query.parameter_mode.unwrap_or_default());

        for (fact_idx, fact_lt) in fact_tables.iter().enumerate() {
            let base_metrics = &base_metrics_by_fact[fact_lt];
            let cluster_filters = &filters_by_fact[fact_lt];

            let mut cluster_tables: Vec<String> = vec![fact_lt.clone()];
            cluster_tables.extend(dim_tables.iter().cloned());
            for flt in cluster_filters {
                if let Some(m) = primary_mapping(snapshot, &flt.object_code) {
                    cluster_tables.push(m.logical_table_id.clone());
                }
            }
            for bm in base_metrics {
                if let Some(obj) = snapshot.objects.get(bm) {
                    for df in &obj.spec.default_filters {
                        used_object_codes.insert(df.object_code.clone());
                        if let Some(m) = primary_mapping(snapshot, &df.object_code) {
                            cluster_tables.push(m.logical_table_id.clone());
                        }
                    }
                    if let Some(w) = &obj.spec.weighting {
                        if let Some(wobj_code) = w
                            .weight_object_code
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            used_object_codes.insert(wobj_code.to_string());
                            if let Some(m) = primary_mapping(snapshot, wobj_code) {
                                cluster_tables.push(m.logical_table_id.clone());
                            }
                        }
                    }
                }
            }

            let join_plan =
                match star.plan(snapshot, std::slice::from_ref(fact_lt), &cluster_tables) {
                    Ok(p) => p,
                    Err(diags) => return error_result(&dialect, diags),
                };

            if !join_plan.bridge_weights.is_empty() {
                for bm in base_metrics {
                    if snapshot
                        .objects
                        .get(bm)
                        .and_then(|o| o.spec.weighting.as_ref())
                        .map(|w| w.mode == WeightingMode::EqualPerEntity)
                        .unwrap_or(false)
                    {
                        return error_result(
                            &dialect,
                            vec![SemanticDiagnostic::error(
                                "WEIGHT_UNIT_AMBIGUOUS",
                                format!(
                                    "EQUAL_PER_ENTITY metric `{bm}` cannot be combined with a multi-valued BRIDGE join"
                                ),
                            )
                            .with_object(bm)],
                        );
                    }
                }
            }

            for cte in &join_plan.ctes {
                if hoisted_seen.insert(cte.cte_name.clone()) {
                    hoisted_ctes.push(cte.clone());
                }
            }
            for t in &join_plan.tables_used {
                tables_used.insert(t.clone());
            }

            let mut select_items: Vec<SelectItem> = Vec::new();
            let mut group_by: Vec<String> = Vec::new();

            for (dim_idx, dim) in query.dimensions.iter().enumerate() {
                let base_expr =
                    match render_mapping_expr(snapshot, &dim.object_code, &join_plan, emitter) {
                        Ok(e) => e,
                        Err(diags) => return error_result(&dialect, diags),
                    };
                let dim_expr = match dim.time_grain {
                    Some(grain) => emitter.render_time_grain(&base_expr, grain),
                    None => base_expr,
                };
                select_items.push(SelectItem {
                    expr_sql: dim_expr.clone(),
                    alias: spine_dim_aliases[dim_idx].clone(),
                });
                group_by.push(dim_expr);
            }

            let fact_alias = format!("f{fact_idx}");
            let mut having_predicates: Vec<String> = Vec::new();
            for bm in base_metrics {
                let m_expr = match render_metric_expr(
                    snapshot,
                    bm,
                    &join_plan,
                    emitter,
                    &mut param_alloc,
                    &mut BTreeSet::new(),
                ) {
                    Ok(e) => e,
                    Err(diags) => return error_result(&dialect, diags),
                };
                if let Some(min_pred) = match render_min_records_having(
                    snapshot,
                    bm,
                    &join_plan,
                    emitter,
                    &mut param_alloc,
                ) {
                    Ok(p) => p,
                    Err(diags) => return error_result(&dialect, diags),
                } {
                    having_predicates.push(min_pred);
                }
                let col_alias = format!("m_{bm}");
                let agg = snapshot
                    .objects
                    .get(bm)
                    .and_then(|o| o.spec.aggregation)
                    .unwrap_or(AggregationKind::Sum);
                base_metric_owner.insert(bm.clone(), (fact_alias.clone(), col_alias.clone(), agg));
                select_items.push(SelectItem {
                    expr_sql: m_expr,
                    alias: col_alias,
                });
            }

            let mut where_predicates: Vec<String> = Vec::new();
            for flt in cluster_filters {
                match render_filter_predicate(snapshot, flt, &join_plan, emitter, &mut param_alloc)
                {
                    Ok(pred) => where_predicates.push(pred),
                    Err(diags) => return error_result(&dialect, diags),
                }
            }

            let cte_name = format!("sw_fact_{fact_idx}");
            fact_ctes.push(FactCtePlan {
                cte_name,
                alias: fact_alias,
                query: LogicalQueryPlan {
                    ctes: Vec::new(), // hoisted to top-level WITH
                    select_items,
                    from_relation: join_plan.base_sql_relation,
                    from_alias: join_plan.base_alias,
                    joins: join_plan.joins,
                    where_predicates,
                    group_by,
                    having_predicates,
                    order_by: Vec::new(),
                    limit: None,
                },
            });
        }

        // 6. Build outer SELECT, ORDER BY, LIMIT
        let mut outer_select_items: Vec<SelectItem> = Vec::new();
        let mut outer_expr_by_code: BTreeMap<String, String> = BTreeMap::new();

        for (dim_idx, dim) in query.dimensions.iter().enumerate() {
            let expr = format!("s.{}", emitter.quote_ident(&spine_dim_aliases[dim_idx]));
            let alias = outer_dim_aliases[dim_idx].clone();
            outer_expr_by_code.insert(alias.clone(), expr.clone());
            outer_expr_by_code
                .entry(dim.object_code.clone())
                .or_insert_with(|| expr.clone());
            outer_select_items.push(SelectItem {
                expr_sql: expr,
                alias,
            });
        }

        for m_code in &query.metrics {
            let expr = match render_outer_metric_expr(
                snapshot,
                m_code,
                &base_metric_owner,
                emitter,
                &mut BTreeSet::new(),
            ) {
                Ok(e) => e,
                Err(diags) => return error_result(&dialect, diags),
            };
            outer_expr_by_code.insert(m_code.clone(), expr.clone());
            outer_select_items.push(SelectItem {
                expr_sql: expr,
                alias: m_code.clone(),
            });
        }

        let mut outer_order_by: Vec<OrderByItem> = Vec::new();
        for ord in &query.order_by {
            let Some(expr_sql) = outer_expr_by_code.get(&ord.object_code) else {
                return error_result(
                    &dialect,
                    vec![SemanticDiagnostic::error(
                        "ORDER_BY_NOT_PROJECTED",
                        format!(
                            "In MULTI_FACT_CTE mode, orderBy object `{}` must be projected in dimensions or metrics",
                            ord.object_code
                        ),
                    )
                    .with_object(&ord.object_code)],
                );
            };
            outer_order_by.push(OrderByItem {
                expr_sql: expr_sql.clone(),
                direction: ord.direction,
            });
        }

        let mut all_cte_names: Vec<String> =
            hoisted_ctes.iter().map(|c| c.cte_name.clone()).collect();
        for fc in &fact_ctes {
            all_cte_names.push(fc.cte_name.clone());
        }
        if !spine_dim_aliases.is_empty() {
            all_cte_names.push("sw_spine".into());
        }

        let multi_plan = MultiFactQueryPlan {
            hoisted_ctes,
            fact_ctes,
            spine_dim_aliases,
            outer_select_items,
            outer_order_by,
            limit: query.limit,
        };

        let rendered_sql = match emitter.emit_multi_fact_query(&multi_plan) {
            Ok(sql) => sql,
            Err(err) => {
                return error_result(
                    &dialect,
                    vec![SemanticDiagnostic::error("SQL_EMIT_ERROR", err)],
                );
            }
        };

        let plan_summary = PlanSummary {
            strategy: "MULTI_FACT_CTE".into(),
            ctes: all_cte_names,
            tables_used: tables_used.into_iter().collect(),
        };

        // 7. Same-process post-compile bind, transitive lineage, and policy gate
        finalize_compiled_sql(
            snapshot,
            &dialect,
            rendered_sql,
            plan_summary,
            &used_object_codes,
            &multi_plan.hoisted_ctes,
            param_alloc.into_params(),
            principal,
            options.compile_mode,
            options.expected_policy_digest.as_deref(),
        )
    }
}

fn expand_metric_to_fact_clusters(
    snapshot: &PreparedSemanticSnapshot,
    obj_code: &str,
    by_fact: &mut BTreeMap<String, Vec<String>>,
    seen_base: &mut BTreeSet<String>,
    used_objects: &mut BTreeSet<String>,
    visiting: &mut BTreeSet<String>,
) -> Result<(), Vec<SemanticDiagnostic>> {
    if !visiting.insert(obj_code.to_string()) {
        return Err(vec![SemanticDiagnostic::error(
            "CYCLIC_DERIVED_METRIC",
            format!("Cyclic DERIVED metric `{obj_code}`"),
        )
        .with_object(obj_code)]);
    }
    used_objects.insert(obj_code.to_string());

    let obj = snapshot.objects.get(obj_code).ok_or_else(|| {
        vec![SemanticDiagnostic::error(
            "UNKNOWN_SEMANTIC_OBJECT",
            format!("Unknown metric `{obj_code}`"),
        )
        .with_object(obj_code)]
    })?;

    if obj.spec.metric_kind == Some(MetricKind::Derived) {
        if let Some(formula) = obj
            .spec
            .formula
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let ast = parse_metric_formula(formula).map_err(|msg| {
                vec![SemanticDiagnostic::error(
                    "INVALID_METRIC_FORMULA",
                    format!("DERIVED metric `{obj_code}` has invalid formula `{formula}`: {msg}"),
                )
                .with_object(obj_code)]
            })?;
            for dep in ast.referenced_metrics() {
                expand_metric_to_fact_clusters(
                    snapshot,
                    &dep,
                    by_fact,
                    seen_base,
                    used_objects,
                    visiting,
                )?;
            }
        } else {
            let num = obj.spec.numerator_object_code.as_deref().ok_or_else(|| {
                vec![SemanticDiagnostic::error(
                    "INVALID_DERIVED_METRIC",
                    format!("DERIVED metric `{obj_code}` missing numeratorObjectCode"),
                )
                .with_object(obj_code)]
            })?;
            let den = obj.spec.denominator_object_code.as_deref().ok_or_else(|| {
                vec![SemanticDiagnostic::error(
                    "INVALID_DERIVED_METRIC",
                    format!("DERIVED metric `{obj_code}` missing denominatorObjectCode"),
                )
                .with_object(obj_code)]
            })?;
            expand_metric_to_fact_clusters(
                snapshot,
                num,
                by_fact,
                seen_base,
                used_objects,
                visiting,
            )?;
            expand_metric_to_fact_clusters(
                snapshot,
                den,
                by_fact,
                seen_base,
                used_objects,
                visiting,
            )?;
        }
    } else if let Some(mapping) = primary_mapping(snapshot, obj_code) {
        if seen_base.insert(obj_code.to_string()) {
            by_fact
                .entry(mapping.logical_table_id.clone())
                .or_default()
                .push(obj_code.to_string());
        }
    } else {
        return Err(vec![SemanticDiagnostic::error(
            "UNMAPPED_SEMANTIC_OBJECT",
            format!("Metric `{obj_code}` has no mapping"),
        )
        .with_object(obj_code)]);
    }

    visiting.remove(obj_code);
    Ok(())
}

fn conformed_dimension_suggestions(
    snapshot: &PreparedSemanticSnapshot,
    fact_tables: &[String],
) -> Vec<String> {
    let star = StarJoinPlanner;
    let mut out = Vec::new();
    for obj in snapshot.objects.values() {
        if !matches!(
            obj.object_type,
            ObjectType::Dimension | ObjectType::Attribute
        ) {
            continue;
        }
        let Some(mapping) = primary_mapping(snapshot, &obj.object_code) else {
            continue;
        };
        let dim_lt = &mapping.logical_table_id;
        let all_ok = fact_tables.iter().all(|fact_lt| {
            star.plan(
                snapshot,
                std::slice::from_ref(fact_lt),
                &[fact_lt.clone(), dim_lt.clone()],
            )
            .is_ok()
        });
        if all_ok {
            out.push(obj.object_code.clone());
        }
    }
    out
}

fn render_outer_metric_expr(
    snapshot: &PreparedSemanticSnapshot,
    obj_code: &str,
    base_metric_owner: &BTreeMap<String, (String, String, AggregationKind)>,
    emitter: &dyn DialectEmitter,
    visiting: &mut BTreeSet<String>,
) -> Result<String, Vec<SemanticDiagnostic>> {
    if !visiting.insert(obj_code.to_string()) {
        return Err(vec![SemanticDiagnostic::error(
            "CYCLIC_DERIVED_METRIC",
            format!("Cyclic DERIVED metric `{obj_code}`"),
        )
        .with_object(obj_code)]);
    }

    let obj = snapshot.objects.get(obj_code).ok_or_else(|| {
        vec![SemanticDiagnostic::error(
            "UNKNOWN_SEMANTIC_OBJECT",
            format!("Unknown metric `{obj_code}`"),
        )
        .with_object(obj_code)]
    })?;

    let expr = if obj.spec.metric_kind == Some(MetricKind::Derived) {
        if let Some(formula) = obj
            .spec
            .formula
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let ast = parse_metric_formula(formula).map_err(|msg| {
                vec![SemanticDiagnostic::error(
                    "INVALID_METRIC_FORMULA",
                    format!("DERIVED metric `{obj_code}` has invalid formula `{formula}`: {msg}"),
                )
                .with_object(obj_code)]
            })?;
            render_formula_expr(&ast, emitter, &mut |child_code| {
                render_outer_metric_expr(snapshot, child_code, base_metric_owner, emitter, visiting)
            })?
        } else {
            let num_code = obj.spec.numerator_object_code.as_deref().unwrap();
            let den_code = obj.spec.denominator_object_code.as_deref().unwrap();
            let num_sql =
                render_outer_metric_expr(snapshot, num_code, base_metric_owner, emitter, visiting)?;
            let den_sql =
                render_outer_metric_expr(snapshot, den_code, base_metric_owner, emitter, visiting)?;
            emitter.render_safe_divide(&num_sql, &den_sql)
        }
    } else {
        let (fact_alias, col_alias, agg) = base_metric_owner.get(obj_code).ok_or_else(|| {
            vec![SemanticDiagnostic::error(
                "UNPLANNED_METRIC",
                format!("Base metric `{obj_code}` was not assigned to a fact CTE"),
            )
            .with_object(obj_code)]
        })?;
        let col_ref = format!("{fact_alias}.{}", emitter.quote_ident(col_alias));
        match agg {
            AggregationKind::Count | AggregationKind::CountDistinct => {
                format!("COALESCE({col_ref}, 0)")
            }
            _ => col_ref,
        }
    };

    visiting.remove(obj_code);
    Ok(expr)
}
