//! `sqlward-semantic`: Deterministic offline semantic ontology compiler.
//!
//! Compiles `(OntologySnapshot, PhysicalSchema, SemanticQuery)` into AST-hygienic,
//! dialect-valid SQL (`postgres`, `duckdb`, `mysql`), computes transitive physical column
//! lineage across `expressionSql` and `customViewSql`, and enforces `PolicySnapshot`
//! guardrails in the same offline process.

pub mod compiler;
pub mod context;
pub mod emitter;
pub mod expr;
pub mod multi_fact;
pub mod planner;
pub mod types;

pub use compiler::{
    compile_semantic_query, compile_semantic_query_with, compile_semantic_query_with_options,
    prepare_semantic_snapshot, PrepareSemanticError, PrepareSemanticSummary,
    PreparedSemanticSnapshot,
};
pub use context::{
    retrieve_semantic_context, SemanticContextAttribute, SemanticContextDimension,
    SemanticContextMetric, SemanticContextRequest, SemanticContextSlice,
    DEFAULT_SEMANTIC_CONTEXT_MAX_BYTES,
};
pub use emitter::{
    default_emitter, DialectEmitter, DuckDbEmitter, FactCtePlan, LogicalQueryPlan,
    MultiFactQueryPlan, MySqlEmitter, OrderByItem, PostgresEmitter, SelectItem,
    TwoStageWeightedQueryPlan,
};
pub use multi_fact::MultiFactCtePlanner;
pub use planner::{CteDefinition, JoinPlan, JoinPlanner, JoinStep, StarJoinPlanner};
pub use sqlward_semantic_core as core;
pub use sqlward_semantic_core::{
    canonical, catalog, formula, import_apache_ossie, interop, ontology, parse_metric_formula,
    relational_ir, OssieImportResult, OssieImportStatus,
};
pub use types::*;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sqlward_policy::m6_policy::{
        PolicyProfile, PolicySnapshot, TrustedPrincipal, TrustedRelation,
    };
    use std::collections::BTreeMap;

    fn sample_physical_schema() -> PhysicalSchema {
        BTreeMap::from([
            (
                "ods.orders".into(),
                vec![
                    "order_id".into(),
                    "customer_id".into(),
                    "tenant_id".into(),
                    "gross_amount".into(),
                    "discount_amount".into(),
                    "channel".into(),
                    "order_date".into(),
                    "customer_ssn".into(),
                ],
            ),
            (
                "dim.customers".into(),
                vec![
                    "customer_id".into(),
                    "tenant_id".into(),
                    "region_code".into(),
                    "country_id".into(),
                    "gross_amount".into(), // Intentional collision with ods.orders.gross_amount
                    "email".into(),
                ],
            ),
            (
                "dim.countries".into(),
                vec!["country_id".into(), "country_name".into()],
            ),
            (
                "ods.order_items".into(),
                vec!["item_id".into(), "order_id".into(), "sku".into()],
            ),
            (
                "ods.refunds".into(),
                vec![
                    "refund_id".into(),
                    "order_id".into(),
                    "refund_amount".into(),
                ],
            ),
        ])
    }

    fn sample_ontology(dialect: &str) -> OntologySnapshot {
        OntologySnapshot {
            schema_version: "1.0.0".into(),
            snapshot_id: "retail-analytics-v12".into(),
            dialect: dialect.into(),
            default_catalog: None,
            default_schema: None,
            logical_tables: vec![
                LogicalTable {
                    logical_table_id: "lt_orders".into(),
                    table_role: TableRole::Fact,
                    physical_relation: Some("ods.orders".into()),
                    custom_view_sql: None,
                    logical_size: None,
                },
                LogicalTable {
                    logical_table_id: "lt_customers".into(),
                    table_role: TableRole::Lookup,
                    physical_relation: Some("dim.customers".into()),
                    custom_view_sql: None,
                    logical_size: None,
                },
                LogicalTable {
                    logical_table_id: "lt_countries".into(),
                    table_role: TableRole::Dimension,
                    physical_relation: Some("dim.countries".into()),
                    custom_view_sql: None,
                    logical_size: None,
                },
                LogicalTable {
                    logical_table_id: "lt_order_items".into(),
                    table_role: TableRole::Dimension,
                    physical_relation: Some("ods.order_items".into()),
                    custom_view_sql: None,
                    logical_size: None,
                },
                LogicalTable {
                    logical_table_id: "lt_refunds".into(),
                    table_role: TableRole::Fact,
                    physical_relation: Some("ods.refunds".into()),
                    custom_view_sql: None,
                    logical_size: None,
                },
            ],
            objects: vec![
                SemanticObject {
                    object_code: "net_revenue".into(),
                    object_type: ObjectType::Metric,
                    max_sensitivity: Some("L2".into()),
                    value_type: None,
                    spec: SemanticObjectSpec {
                        metric_kind: Some(MetricKind::Base),
                        aggregation: Some(AggregationKind::Sum),
                        allowed_dimensions: vec![
                            "region".into(),
                            "order_date".into(),
                            "channel".into(),
                            "country_name".into(),
                            "sku".into(),
                        ],
                        ..Default::default()
                    },
                },
                SemanticObject {
                    object_code: "order_count".into(),
                    object_type: ObjectType::Metric,
                    max_sensitivity: Some("L1".into()),
                    value_type: None,
                    spec: SemanticObjectSpec {
                        metric_kind: Some(MetricKind::Base),
                        aggregation: Some(AggregationKind::Count),
                        allowed_dimensions: vec!["region".into(), "order_date".into()],
                        ..Default::default()
                    },
                },
                SemanticObject {
                    object_code: "avg_order_value".into(),
                    object_type: ObjectType::Metric,
                    max_sensitivity: Some("L2".into()),
                    value_type: None,
                    spec: SemanticObjectSpec {
                        metric_kind: Some(MetricKind::Derived),
                        numerator_object_code: Some("net_revenue".into()),
                        denominator_object_code: Some("order_count".into()),
                        allowed_dimensions: vec!["region".into(), "order_date".into()],
                        ..Default::default()
                    },
                },
                SemanticObject {
                    object_code: "refund_total".into(),
                    object_type: ObjectType::Metric,
                    max_sensitivity: Some("L2".into()),
                    value_type: None,
                    spec: SemanticObjectSpec {
                        metric_kind: Some(MetricKind::Base),
                        aggregation: Some(AggregationKind::Sum),
                        ..Default::default()
                    },
                },
                SemanticObject {
                    object_code: "region".into(),
                    object_type: ObjectType::Attribute,
                    max_sensitivity: Some("L1".into()),
                    value_type: None,
                    spec: Default::default(),
                },
                SemanticObject {
                    object_code: "order_date".into(),
                    object_type: ObjectType::Dimension,
                    max_sensitivity: Some("L1".into()),
                    value_type: None,
                    spec: Default::default(),
                },
                SemanticObject {
                    object_code: "channel".into(),
                    object_type: ObjectType::Attribute,
                    max_sensitivity: Some("L1".into()),
                    value_type: None,
                    spec: Default::default(),
                },
                SemanticObject {
                    object_code: "country_name".into(),
                    object_type: ObjectType::Dimension,
                    max_sensitivity: Some("L1".into()),
                    value_type: None,
                    spec: Default::default(),
                },
                SemanticObject {
                    object_code: "sku".into(),
                    object_type: ObjectType::Attribute,
                    max_sensitivity: Some("L1".into()),
                    value_type: None,
                    spec: Default::default(),
                },
            ],
            mappings: vec![
                SemanticMapping {
                    object_code: "net_revenue".into(),
                    mapping_role: MappingRole::Measure,
                    logical_table_id: "lt_orders".into(),
                    physical_column: None,
                    expression_sql: Some("gross_amount - discount_amount".into()),
                    value_normalization: None,
                    priority: 100,
                },
                SemanticMapping {
                    object_code: "order_count".into(),
                    mapping_role: MappingRole::Measure,
                    logical_table_id: "lt_orders".into(),
                    physical_column: Some("order_id".into()),
                    expression_sql: None,
                    value_normalization: None,
                    priority: 100,
                },
                SemanticMapping {
                    object_code: "refund_total".into(),
                    mapping_role: MappingRole::Measure,
                    logical_table_id: "lt_refunds".into(),
                    physical_column: Some("refund_amount".into()),
                    expression_sql: None,
                    value_normalization: None,
                    priority: 100,
                },
                SemanticMapping {
                    object_code: "region".into(),
                    mapping_role: MappingRole::Desc,
                    logical_table_id: "lt_customers".into(),
                    physical_column: None,
                    expression_sql: Some("LOWER(TRIM(region_code))".into()),
                    value_normalization: Some(BTreeMap::from([
                        ("eu".into(), "Europe".into()),
                        ("na".into(), "North America".into()),
                    ])),
                    priority: 100,
                },
                SemanticMapping {
                    object_code: "order_date".into(),
                    mapping_role: MappingRole::Time,
                    logical_table_id: "lt_orders".into(),
                    physical_column: Some("order_date".into()),
                    expression_sql: None,
                    value_normalization: None,
                    priority: 100,
                },
                SemanticMapping {
                    object_code: "channel".into(),
                    mapping_role: MappingRole::Filter,
                    logical_table_id: "lt_orders".into(),
                    physical_column: Some("channel".into()),
                    expression_sql: None,
                    value_normalization: None,
                    priority: 100,
                },
                SemanticMapping {
                    object_code: "country_name".into(),
                    mapping_role: MappingRole::Desc,
                    logical_table_id: "lt_countries".into(),
                    physical_column: Some("country_name".into()),
                    expression_sql: None,
                    value_normalization: None,
                    priority: 100,
                },
                SemanticMapping {
                    object_code: "sku".into(),
                    mapping_role: MappingRole::Desc,
                    logical_table_id: "lt_order_items".into(),
                    physical_column: Some("sku".into()),
                    expression_sql: None,
                    value_normalization: None,
                    priority: 100,
                },
            ],
            links: vec![
                SemanticLink {
                    from_logical_table_id: "lt_orders".into(),
                    to_logical_table_id: "lt_customers".into(),
                    link_type: Some("HAS_ATTRIBUTE".into()),
                    cardinality: Cardinality::ManyToOne,
                    join_specs: vec![
                        JoinSpec {
                            left_column: "customer_id".into(),
                            right_column: "customer_id".into(),
                            join_type: JoinType::Left,
                        },
                        JoinSpec {
                            left_column: "tenant_id".into(),
                            right_column: "tenant_id".into(),
                            join_type: JoinType::Left,
                        },
                    ],
                    allocation_weight_column: None,
                    join_cost: None,
                },
                SemanticLink {
                    from_logical_table_id: "lt_customers".into(),
                    to_logical_table_id: "lt_countries".into(),
                    link_type: Some("BELONGS_TO".into()),
                    cardinality: Cardinality::ManyToOne,
                    join_specs: vec![JoinSpec {
                        left_column: "country_id".into(),
                        right_column: "country_id".into(),
                        join_type: JoinType::Left,
                    }],
                    allocation_weight_column: None,
                    join_cost: None,
                },
                SemanticLink {
                    from_logical_table_id: "lt_orders".into(),
                    to_logical_table_id: "lt_order_items".into(),
                    link_type: Some("HAS_ITEMS".into()),
                    cardinality: Cardinality::OneToMany,
                    join_specs: vec![JoinSpec {
                        left_column: "order_id".into(),
                        right_column: "order_id".into(),
                        join_type: JoinType::Left,
                    }],
                    allocation_weight_column: None,
                    join_cost: None,
                },
            ],
            allowed_functions: Vec::new(),
            extensions: BTreeMap::new(),
        }
    }

    #[test]
    fn prepare_fails_fast_on_unknown_column_in_expression() {
        let mut ont = sample_ontology("postgres");
        ont.mappings[0].expression_sql = Some("gross_amount - nonexistent_col".into());
        let err = prepare_semantic_snapshot(ont, sample_physical_schema(), None).unwrap_err();
        assert_eq!(err.diagnostics.len(), 1);
        assert_eq!(err.diagnostics[0].code, "UNKNOWN_COLUMN_IN_EXPRESSION");
        assert_eq!(
            err.diagnostics[0].object_code.as_deref(),
            Some("net_revenue")
        );
        let details = err.diagnostics[0].details.as_ref().unwrap();
        assert_eq!(details["table"], "ods.orders");
        assert_eq!(details["column"], "nonexistent_col");
    }

    #[test]
    fn star_join_qualifies_ambiguous_expression_and_wraps_value_normalization_and_non_projected_filter(
    ) {
        let prepared =
            prepare_semantic_snapshot(sample_ontology("postgres"), sample_physical_schema(), None)
                .expect("prepare");
        assert!(
            prepared.object_lineage["net_revenue"].contains(&"ods.orders.gross_amount".to_string())
        );
        assert!(prepared.object_lineage["net_revenue"]
            .contains(&"ods.orders.discount_amount".to_string()));

        let query = SemanticQuery {
            query_id: Some("q-001".into()),
            metrics: vec!["net_revenue".into()],
            dimensions: vec![
                DimensionRequest {
                    object_code: "region".into(),
                    time_grain: None,
                    output_alias: None,
                },
                DimensionRequest {
                    object_code: "order_date".into(),
                    time_grain: Some(TimeGrain::Month),
                    output_alias: None,
                },
            ],
            filters: vec![
                FilterRequest {
                    object_code: "channel".into(),
                    op: FilterOp::In,
                    values: vec![json!("ONLINE"), json!("PARTNER")],
                },
                FilterRequest {
                    object_code: "order_date".into(),
                    op: FilterOp::Gte,
                    values: vec![json!("2025-01-01")],
                },
            ],
            order_by: vec![OrderByRequest {
                object_code: "order_date".into(),
                direction: SortDirection::Asc,
            }],
            limit: Some(100),
            planner_mode: None,
            parameter_mode: None,
        };

        let res = compile_semantic_query(&prepared, &query, None);
        assert_eq!(
            res.status,
            CompileStatus::Ok,
            "diagnostics: {:?}",
            res.diagnostics
        );
        let sql = res.sql.expect("sql");
        // AST alias qualification prevents ambiguity even though dim.customers also has gross_amount
        assert!(
            sql.contains("t0.gross_amount - t0.discount_amount"),
            "sql={sql}"
        );
        // Composite key join
        assert!(
            sql.contains("ON t0.customer_id = t1.customer_id AND t0.tenant_id = t1.tenant_id"),
            "sql={sql}"
        );
        // Parenthesized valueNormalization wrapping complex expressionSql
        assert!(
            sql.contains("CASE ((LOWER(TRIM(t1.region_code)))) WHEN 'eu' THEN 'Europe' WHEN 'na' THEN 'North America' ELSE LOWER(TRIM(t1.region_code)) END"),
            "sql={sql}"
        );
        // Non-projected attribute filter emitted in WHERE
        assert!(
            sql.contains("t0.channel IN ('ONLINE', 'PARTNER')"),
            "sql={sql}"
        );
        assert!(
            sql.contains("DATE_TRUNC('month', t0.order_date)"),
            "sql={sql}"
        );
        assert!(sql.contains("LIMIT 100"), "sql={sql}");
        assert_eq!(res.plan_summary.strategy, "STAR_JOIN");
        assert_eq!(res.lineage.max_sensitivity.as_deref(), Some("L2"));
    }

    #[test]
    fn multi_hop_safe_join_resolves_two_hops() {
        let prepared =
            prepare_semantic_snapshot(sample_ontology("postgres"), sample_physical_schema(), None)
                .expect("prepare");
        let query = SemanticQuery {
            query_id: None,
            metrics: vec!["net_revenue".into()],
            dimensions: vec![DimensionRequest {
                object_code: "country_name".into(),
                time_grain: None,
                output_alias: None,
            }],
            filters: vec![],
            order_by: vec![],
            limit: None,
            planner_mode: None,
            parameter_mode: None,
        };
        let res = compile_semantic_query(&prepared, &query, None);
        assert_eq!(
            res.status,
            CompileStatus::Ok,
            "diagnostics: {:?}",
            res.diagnostics
        );
        let sql = res.sql.unwrap();
        assert!(sql.contains("LEFT JOIN dim.customers AS t1"), "sql={sql}");
        assert!(
            sql.contains("LEFT JOIN dim.countries AS t2 ON t1.country_id = t2.country_id"),
            "sql={sql}"
        );
    }

    #[test]
    fn fanout_1_to_n_edge_is_blocked_with_fanout_risk_unresolved() {
        let prepared =
            prepare_semantic_snapshot(sample_ontology("postgres"), sample_physical_schema(), None)
                .expect("prepare");
        let query = SemanticQuery {
            query_id: None,
            metrics: vec!["net_revenue".into()],
            dimensions: vec![DimensionRequest {
                object_code: "sku".into(),
                time_grain: None,
                output_alias: None,
            }],
            filters: vec![],
            order_by: vec![],
            limit: None,
            planner_mode: None,
            parameter_mode: None,
        };
        let res = compile_semantic_query(&prepared, &query, None);
        assert_eq!(res.status, CompileStatus::Error);
        assert!(res.sql.is_none());
        assert_eq!(res.diagnostics[0].code, "FANOUT_RISK_UNRESOLVED");
        assert_eq!(
            res.diagnostics[0].details.as_ref().unwrap()["cardinality"],
            "1:N"
        );
    }

    #[test]
    fn cross_fact_query_blocked_with_multi_fact_unsupported() {
        let prepared =
            prepare_semantic_snapshot(sample_ontology("postgres"), sample_physical_schema(), None)
                .expect("prepare");
        let query = SemanticQuery {
            query_id: None,
            metrics: vec!["net_revenue".into(), "refund_total".into()],
            dimensions: vec![],
            filters: vec![],
            order_by: vec![],
            limit: None,
            planner_mode: None,
            parameter_mode: None,
        };
        let res = compile_semantic_query(&prepared, &query, None);
        assert_eq!(res.status, CompileStatus::Error);
        assert_eq!(res.diagnostics[0].code, "MULTI_FACT_UNSUPPORTED");
    }

    #[test]
    fn derived_ratio_metric_across_postgres_duckdb_mysql() {
        let query = SemanticQuery {
            query_id: None,
            metrics: vec!["avg_order_value".into()],
            dimensions: vec![DimensionRequest {
                object_code: "order_date".into(),
                time_grain: Some(TimeGrain::Month),
                output_alias: None,
            }],
            filters: vec![],
            order_by: vec![],
            limit: None,
            planner_mode: None,
            parameter_mode: None,
        };

        // Postgres
        let pg =
            prepare_semantic_snapshot(sample_ontology("postgres"), sample_physical_schema(), None)
                .unwrap();
        let pg_res = compile_semantic_query(&pg, &query, None);
        assert_eq!(pg_res.status, CompileStatus::Ok);
        let pg_sql = pg_res.sql.unwrap();
        assert!(
            pg_sql.contains("CAST(SUM(t0.gross_amount - t0.discount_amount) AS DOUBLE PRECISION) / NULLIF(CAST(COUNT(t0.order_id) AS DOUBLE PRECISION), 0)"),
            "pg_sql={pg_sql}"
        );

        // DuckDB
        let duck =
            prepare_semantic_snapshot(sample_ontology("duckdb"), sample_physical_schema(), None)
                .unwrap();
        let duck_res = compile_semantic_query(&duck, &query, None);
        assert_eq!(duck_res.status, CompileStatus::Ok);
        let duck_sql = duck_res.sql.unwrap();
        assert!(
            duck_sql.contains("CAST(SUM(t0.gross_amount - t0.discount_amount) AS DOUBLE) / NULLIF(CAST(COUNT(t0.order_id) AS DOUBLE), 0)"),
            "duck_sql={duck_sql}"
        );

        // MySQL
        let my =
            prepare_semantic_snapshot(sample_ontology("mysql"), sample_physical_schema(), None)
                .unwrap();
        let my_res = compile_semantic_query(&my, &query, None);
        assert_eq!(my_res.status, CompileStatus::Ok);
        let my_sql = my_res.sql.unwrap();
        assert!(
            my_sql.contains("CAST(SUM(t0.gross_amount - t0.discount_amount) AS DOUBLE) / NULLIF(CAST(COUNT(t0.order_id) AS DOUBLE), 0)"),
            "my_sql={my_sql}"
        );
        assert!(
            my_sql.contains("DATE_FORMAT(t0.order_date, '%Y-%m-01')"),
            "my_sql={my_sql}"
        );
    }

    #[test]
    fn pii_hidden_inside_expression_or_custom_view_is_denied() {
        let mut ont = sample_ontology("postgres");
        // Replace lt_orders with a customViewSql that touches customer_ssn (PII)
        ont.logical_tables[0].physical_relation = None;
        ont.logical_tables[0].custom_view_sql = Some(
            "SELECT order_id, customer_id, tenant_id, gross_amount, discount_amount, channel, order_date, CASE WHEN customer_ssn IS NOT NULL THEN 1 ELSE 0 END AS has_ssn FROM ods.orders".into(),
        );

        let mut policy = PolicySnapshot::new("pol-pii", "1.0.0");
        policy.profile = PolicyProfile::ReadOnly;
        policy.denied_labels = vec!["PII".into()];
        policy.enforce_column_acl = true;
        policy.relations.insert(
            "ods.orders".into(),
            TrustedRelation {
                kind: "table".into(),
                sensitivity_labels: Some(vec![]),
                columns: Some(sample_physical_schema()["ods.orders"].clone()),
                column_labels: BTreeMap::from([("customer_ssn".into(), vec!["PII".into()])]),
                view_sql: None,
            },
        );

        let prepared = prepare_semantic_snapshot(ont, sample_physical_schema(), Some(policy))
            .expect("prepare");
        let principal = TrustedPrincipal {
            principal_id: "analyst-1".into(),
            tenant_id: Some("t1".into()),
            roles: vec!["analyst".into()],
        };
        let query = SemanticQuery {
            query_id: None,
            metrics: vec!["net_revenue".into()],
            dimensions: vec![],
            filters: vec![],
            order_by: vec![],
            limit: None,
            planner_mode: None,
            parameter_mode: None,
        };
        let res = compile_semantic_query(&prepared, &query, Some(&principal));
        assert_eq!(res.status, CompileStatus::Denied);
        assert!(res.sql.is_none());
        assert!(!res.policy_decision.allowed);
        assert!(
            res.policy_decision
                .violations
                .iter()
                .any(|v| v.physical_column.as_deref() == Some("ods.orders.customer_ssn")),
            "violations={:?}",
            res.policy_decision.violations
        );
        assert!(res.plan_summary.ctes.contains(&"lt_orders".to_string()));
    }

    #[test]
    fn pii_hidden_inside_expression_sql_is_denied() {
        let mut ont = sample_ontology("postgres");
        ont.mappings[0].expression_sql =
            Some("CASE WHEN customer_ssn IS NOT NULL THEN gross_amount ELSE 0 END".into());

        let mut policy = PolicySnapshot::new("pol-pii-expr", "1.0.0");
        policy.profile = PolicyProfile::ReadOnly;
        policy.denied_labels = vec!["PII".into()];
        policy.enforce_column_acl = true;
        policy.relations.insert(
            "ods.orders".into(),
            TrustedRelation {
                kind: "table".into(),
                sensitivity_labels: Some(vec![]),
                columns: Some(sample_physical_schema()["ods.orders"].clone()),
                column_labels: BTreeMap::from([("customer_ssn".into(), vec!["PII".into()])]),
                view_sql: None,
            },
        );

        let prepared = prepare_semantic_snapshot(ont, sample_physical_schema(), Some(policy))
            .expect("prepare");
        let principal = TrustedPrincipal {
            principal_id: "analyst-1".into(),
            tenant_id: Some("t1".into()),
            roles: vec!["analyst".into()],
        };
        let query = SemanticQuery {
            query_id: None,
            metrics: vec!["net_revenue".into()],
            dimensions: vec![],
            filters: vec![],
            order_by: vec![],
            limit: None,
            planner_mode: None,
            parameter_mode: None,
        };
        let res = compile_semantic_query(&prepared, &query, Some(&principal));
        assert_eq!(res.status, CompileStatus::Denied);
        assert!(res.sql.is_none());
        assert!(!res.policy_decision.allowed);
        assert!(
            res.policy_decision
                .violations
                .iter()
                .any(|v| v.physical_column.as_deref() == Some("ods.orders.customer_ssn")),
            "violations={:?}",
            res.policy_decision.violations
        );
    }

    #[test]
    fn disallowed_dimension_returns_actionable_diagnostics() {
        let prepared =
            prepare_semantic_snapshot(sample_ontology("postgres"), sample_physical_schema(), None)
                .expect("prepare");
        let query = SemanticQuery {
            query_id: None,
            metrics: vec!["order_count".into()],
            dimensions: vec![DimensionRequest {
                object_code: "channel".into(),
                time_grain: None,
                output_alias: None,
            }],
            filters: vec![],
            order_by: vec![],
            limit: None,
            planner_mode: None,
            parameter_mode: None,
        };
        let res = compile_semantic_query(&prepared, &query, None);
        assert_eq!(res.status, CompileStatus::Error);
        assert!(res.sql.is_none());
        assert_eq!(res.diagnostics[0].code, "DISALLOWED_DIMENSION");
        assert_eq!(
            res.diagnostics[0].suggestions,
            vec!["region".to_string(), "order_date".to_string()]
        );
    }

    #[test]
    fn custom_join_planner_and_dialect_emitter_traits_work() {
        struct CustomDialect;
        impl DialectEmitter for CustomDialect {
            fn dialect_name(&self) -> &'static str {
                "postgres"
            }
            fn quote_ident(&self, ident: &str) -> String {
                format!("\"{ident}\"")
            }
            fn render_safe_divide(&self, n: &str, d: &str) -> String {
                format!("SAFE_DIVIDE({n}, {d})")
            }
            fn render_time_grain(&self, expr: &str, _grain: TimeGrain) -> String {
                format!("CUSTOM_TRUNC({expr})")
            }
        }

        let prepared =
            prepare_semantic_snapshot(sample_ontology("postgres"), sample_physical_schema(), None)
                .expect("prepare");
        let query = SemanticQuery {
            query_id: None,
            metrics: vec!["avg_order_value".into()],
            dimensions: vec![],
            filters: vec![],
            order_by: vec![],
            limit: None,
            planner_mode: None,
            parameter_mode: None,
        };
        let res =
            compile_semantic_query_with(&prepared, &query, None, &StarJoinPlanner, &CustomDialect);
        assert_eq!(res.status, CompileStatus::Ok);
        assert!(res.sql.unwrap().contains("SAFE_DIVIDE("));
    }

    fn multi_fact_ontology(dialect: &str) -> OntologySnapshot {
        let mut ont = sample_ontology(dialect);
        // Link lt_refunds -> lt_orders (N:1) so lt_refunds can reach lt_customers (region)
        ont.links.push(SemanticLink {
            from_logical_table_id: "lt_refunds".into(),
            to_logical_table_id: "lt_orders".into(),
            link_type: Some("REFUND_OF_ORDER".into()),
            cardinality: Cardinality::ManyToOne,
            join_specs: vec![JoinSpec {
                left_column: "order_id".into(),
                right_column: "order_id".into(),
                join_type: JoinType::Left,
            }],
            allocation_weight_column: None,
            join_cost: None,
        });
        // Add cross-fact DERIVED ratio metric: refund_rate = refund_total / net_revenue
        ont.objects.push(SemanticObject {
            object_code: "refund_rate".into(),
            object_type: ObjectType::Metric,
            max_sensitivity: Some("L2".into()),
            value_type: None,
            spec: SemanticObjectSpec {
                metric_kind: Some(MetricKind::Derived),
                numerator_object_code: Some("refund_total".into()),
                denominator_object_code: Some("net_revenue".into()),
                allowed_dimensions: vec!["region".into()],
                ..Default::default()
            },
        });
        ont
    }

    #[test]
    fn multi_fact_cte_compiles_cross_fact_ratio_with_spine_cte() {
        let prepared = prepare_semantic_snapshot(
            multi_fact_ontology("postgres"),
            sample_physical_schema(),
            None,
        )
        .expect("prepare");
        let query = SemanticQuery {
            query_id: Some("mf-1".into()),
            metrics: vec![
                "net_revenue".into(),
                "refund_total".into(),
                "refund_rate".into(),
            ],
            dimensions: vec![DimensionRequest {
                object_code: "region".into(),
                time_grain: None,
                output_alias: None,
            }],
            filters: vec![],
            order_by: vec![OrderByRequest {
                object_code: "net_revenue".into(),
                direction: SortDirection::Desc,
            }],
            limit: Some(10),
            planner_mode: Some(PlannerMode::MultiFactCte),
            parameter_mode: None,
        };
        let res = compile_semantic_query(&prepared, &query, None);
        assert_eq!(res.status, CompileStatus::Ok, "diags={:?}", res.diagnostics);
        assert_eq!(res.plan_summary.strategy, "MULTI_FACT_CTE");
        assert!(res.plan_summary.ctes.contains(&"sw_fact_0".to_string()));
        assert!(res.plan_summary.ctes.contains(&"sw_fact_1".to_string()));
        assert!(res.plan_summary.ctes.contains(&"sw_spine".to_string()));
        let sql = res.sql.unwrap();
        assert!(sql.contains("sw_spine AS ("), "sql={sql}");
        assert!(sql.contains("IS NOT DISTINCT FROM"), "sql={sql}");
        assert!(sql.contains("DOUBLE PRECISION"), "sql={sql}");
        assert!(!sql.contains("FULL OUTER JOIN"), "sql={sql}");
    }

    #[test]
    fn multi_fact_mysql_uses_null_safe_spaceship_operator() {
        let prepared =
            prepare_semantic_snapshot(multi_fact_ontology("mysql"), sample_physical_schema(), None)
                .expect("prepare");
        let query = SemanticQuery {
            query_id: None,
            metrics: vec!["net_revenue".into(), "refund_total".into()],
            dimensions: vec![DimensionRequest {
                object_code: "region".into(),
                time_grain: None,
                output_alias: None,
            }],
            filters: vec![],
            order_by: vec![],
            limit: None,
            planner_mode: Some(PlannerMode::MultiFactCte),
            parameter_mode: None,
        };
        let res = compile_semantic_query(&prepared, &query, None);
        assert_eq!(res.status, CompileStatus::Ok, "diags={:?}", res.diagnostics);
        let sql = res.sql.unwrap();
        assert!(sql.contains("<=>"), "sql={sql}");
        assert!(!sql.contains("FULL OUTER JOIN"), "sql={sql}");
    }

    #[test]
    fn multi_fact_scalar_uses_cross_join_and_non_conformed_dimension_is_rejected() {
        let prepared = prepare_semantic_snapshot(
            multi_fact_ontology("duckdb"),
            sample_physical_schema(),
            None,
        )
        .expect("prepare");

        // Scalar (0 dimensions) -> CROSS JOIN
        let scalar_q = SemanticQuery {
            query_id: None,
            metrics: vec!["net_revenue".into(), "refund_total".into()],
            dimensions: vec![],
            filters: vec![],
            order_by: vec![],
            limit: None,
            planner_mode: Some(PlannerMode::MultiFactCte),
            parameter_mode: None,
        };
        let scalar_res = compile_semantic_query(&prepared, &scalar_q, None);
        assert_eq!(
            scalar_res.status,
            CompileStatus::Ok,
            "diags={:?}",
            scalar_res.diagnostics
        );
        let sql = scalar_res.sql.unwrap();
        assert!(sql.contains("CROSS JOIN"), "sql={sql}");

        // Non-conformed dimension (sku is 1:N from lt_orders, unreachable safely) -> NON_CONFORMED_DIMENSION
        let bad_q = SemanticQuery {
            query_id: None,
            metrics: vec!["net_revenue".into(), "refund_total".into()],
            dimensions: vec![DimensionRequest {
                object_code: "sku".into(),
                time_grain: None,
                output_alias: None,
            }],
            filters: vec![],
            order_by: vec![],
            limit: None,
            planner_mode: Some(PlannerMode::MultiFactCte),
            parameter_mode: None,
        };
        let bad_res = compile_semantic_query(&prepared, &bad_q, None);
        assert_eq!(bad_res.status, CompileStatus::Error);
        assert_eq!(bad_res.diagnostics[0].code, "NON_CONFORMED_DIMENSION");
        assert!(bad_res.diagnostics[0]
            .suggestions
            .contains(&"region".to_string()));
    }
}
