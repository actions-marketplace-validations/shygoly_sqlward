use serde_json::json;
use sqlward_policy::m6_policy::{PolicyProfile, PolicySnapshot, TrustedPrincipal, TrustedRelation};
use sqlward_semantic::*;
use std::collections::BTreeMap;

#[test]
fn apache_ossie_offline_import_compiles_and_rejects_unsupported_constructs_fail_closed() {
    let valid_ossie = json!({
        "specVersion": "0.2.1",
        "name": "ecommerce-ossie-v1",
        "datasets": [
            {
                "name": "orders",
                "source": "ods.orders",
                "role": "FACT",
                "columns": ["order_id", "customer_id", "tenant_id", "gross_amount", "discount_amount", "order_date"],
                "dimensions": [
                    { "name": "order_date", "column": "order_date", "type": "DATE" }
                ],
                "metrics": [
                    { "name": "gross_rev", "aggregation": "SUM", "column": "gross_amount" },
                    { "name": "disc_amt", "aggregation": "SUM", "column": "discount_amount" }
                ]
            },
            {
                "name": "customers",
                "source": "dim.customers",
                "role": "DIMENSION",
                "dimensions": [
                    { "name": "region", "column": "region_code", "valueType": "STRING" }
                ]
            }
        ],
        "metrics": [
            {
                "name": "net_rev",
                "type": "DERIVED",
                "formula": "gross_rev - disc_amt"
            }
        ],
        "relationships": [
            {
                "name": "ORDER_CUSTOMER",
                "from": "orders",
                "to": "customers",
                "cardinality": "N:1",
                "keys": [
                    { "left": "customer_id", "right": "customer_id" },
                    { "left": "tenant_id", "right": "tenant_id" }
                ]
            }
        ]
    });

    let imported = import_apache_ossie(&valid_ossie, "postgres");
    assert_eq!(
        imported.status,
        OssieImportStatus::Ok,
        "diags: {:?}",
        imported.diagnostics
    );
    assert!(imported.ontology_definition.is_some());
    assert!(imported.mapping_set.is_some());
    let dig = imported.snapshot_digest.as_ref().unwrap();
    assert!(
        dig.starts_with("sha256:") && dig.len() == 71,
        "digest: {dig}"
    );

    let snap = prepare_semantic_snapshot(
        imported.ontology_snapshot.unwrap(),
        imported.physical_schema,
        None,
    )
    .unwrap();
    let res = compile_semantic_query(
        &snap,
        &SemanticQuery {
            metrics: vec!["net_rev".into()],
            dimensions: vec![DimensionRequest {
                object_code: "region".into(),
                time_grain: None,
                output_alias: None,
            }],
            ..Default::default()
        },
        None,
    );
    assert_eq!(
        res.status,
        CompileStatus::Ok,
        "diags: {:?}",
        res.diagnostics
    );
    let sql = res.sql.unwrap();
    assert!(sql.contains("SUM(t0.gross_amount) - SUM(t0.discount_amount)"));
    assert!(res
        .lineage
        .physical_columns
        .contains(&"ods.orders.gross_amount".to_string()));
    assert!(res
        .lineage
        .physical_columns
        .contains(&"ods.orders.discount_amount".to_string()));
    assert!(res
        .lineage
        .physical_columns
        .contains(&"dim.customers.region_code".to_string()));

    // Unsupported window & semi-additive modifier MUST fail closed with exact JSON pointer
    let unsupported_ossie = json!({
        "specVersion": "0.2.1",
        "name": "bad-ossie",
        "datasets": [
            {
                "name": "orders",
                "source": "ods.orders",
                "metrics": [
                    { "name": "rolling_rev", "aggregation": "SUM", "column": "gross_amount", "window": "7 days" }
                ]
            }
        ]
    });
    let err = import_apache_ossie(&unsupported_ossie, "postgres");
    assert_eq!(err.status, OssieImportStatus::Error);
    assert!(err.ontology_snapshot.is_none());
    let d = err
        .diagnostics
        .iter()
        .find(|d| d.code == "UNSUPPORTED_OSSIE_CONSTRUCT")
        .expect("UNSUPPORTED_OSSIE_CONSTRUCT");
    assert_eq!(
        d.details.as_ref().unwrap()["path"],
        json!("/datasets/0/metrics/0/window")
    );
}

#[test]
fn typed_filter_validation_and_positional_params_preserve_quoted_markers() {
    let schema = BTreeMap::from([(
        "ods.items".into(),
        vec![
            "price?usd".into(),
            "col$1".into(),
            "order_date".into(),
            "qty".into(),
        ],
    )]);
    let make_ont = |dialect: &str| OntologySnapshot {
        schema_version: ONTOLOGY_SCHEMA_VERSION.into(),
        snapshot_id: format!("params-{dialect}"),
        dialect: dialect.into(),
        default_catalog: None,
        default_schema: None,
        logical_tables: vec![LogicalTable {
            logical_table_id: "lt_items".into(),
            table_role: TableRole::Fact,
            physical_relation: Some("ods.items".into()),
            custom_view_sql: None,
            logical_size: None,
        }],
        objects: vec![
            SemanticObject {
                object_code: "total_price".into(),
                object_type: ObjectType::Metric,
                max_sensitivity: Some("L1".into()),
                value_type: Some("NUMERIC".into()),
                spec: SemanticObjectSpec {
                    metric_kind: Some(MetricKind::Base),
                    aggregation: Some(AggregationKind::Sum),
                    ..Default::default()
                },
            },
            SemanticObject {
                object_code: "label_col".into(),
                object_type: ObjectType::Dimension,
                max_sensitivity: Some("L1".into()),
                value_type: Some("STRING".into()),
                spec: Default::default(),
            },
            SemanticObject {
                object_code: "qty".into(),
                object_type: ObjectType::Attribute,
                max_sensitivity: Some("L1".into()),
                value_type: Some("INTEGER".into()),
                spec: Default::default(),
            },
            SemanticObject {
                object_code: "order_date".into(),
                object_type: ObjectType::Dimension,
                max_sensitivity: Some("L1".into()),
                value_type: Some("DATE".into()),
                spec: Default::default(),
            },
        ],
        mappings: vec![
            SemanticMapping {
                object_code: "total_price".into(),
                mapping_role: MappingRole::Measure,
                logical_table_id: "lt_items".into(),
                physical_column: Some("price?usd".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "label_col".into(),
                mapping_role: MappingRole::Desc,
                logical_table_id: "lt_items".into(),
                physical_column: Some("col$1".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "qty".into(),
                mapping_role: MappingRole::Filter,
                logical_table_id: "lt_items".into(),
                physical_column: Some("qty".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "order_date".into(),
                mapping_role: MappingRole::Time,
                logical_table_id: "lt_items".into(),
                physical_column: Some("order_date".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
        ],
        links: vec![],
        allowed_functions: vec![],
        extensions: BTreeMap::new(),
    };

    let pg_snap = prepare_semantic_snapshot(make_ont("postgres"), schema.clone(), None).unwrap();

    // 1. SQL injection string on INTEGER attribute MUST fail closed in both INLINE and POSITIONAL modes
    for mode in [ParameterMode::Inline, ParameterMode::Positional] {
        let bad = compile_semantic_query(
            &pg_snap,
            &SemanticQuery {
                metrics: vec!["total_price".into()],
                filters: vec![FilterRequest {
                    object_code: "qty".into(),
                    op: FilterOp::Gt,
                    values: vec![json!("100) OR 1=1 --")],
                }],
                parameter_mode: Some(mode),
                ..Default::default()
            },
            None,
        );
        assert_eq!(bad.status, CompileStatus::Error);
        assert!(bad.sql.is_none());
        assert!(bad
            .diagnostics
            .iter()
            .any(|d| d.code == "INCOMPATIBLE_FILTER_VALUE_TYPE"));
    }

    // 2. POSITIONAL mode on Postgres emits $1, $2 while preserving quoted `"price?usd"` and `"col$1"` verbatim
    let pg_pos = compile_semantic_query(
        &pg_snap,
        &SemanticQuery {
            metrics: vec!["total_price".into()],
            dimensions: vec![DimensionRequest {
                object_code: "label_col".into(),
                time_grain: None,
                output_alias: None,
            }],
            filters: vec![
                FilterRequest {
                    object_code: "qty".into(),
                    op: FilterOp::Gte,
                    values: vec![json!(5)],
                },
                FilterRequest {
                    object_code: "order_date".into(),
                    op: FilterOp::Gte,
                    values: vec![json!("2026-01-01")],
                },
            ],
            parameter_mode: Some(ParameterMode::Positional),
            ..Default::default()
        },
        None,
    );
    assert_eq!(
        pg_pos.status,
        CompileStatus::Ok,
        "diags: {:?}",
        pg_pos.diagnostics
    );
    let pg_sql = pg_pos.sql.unwrap();
    assert!(pg_sql.contains("\"price?usd\""));
    assert!(pg_sql.contains("\"col$1\""));
    assert!(pg_sql.contains("t0.qty >= $1 AND t0.order_date >= $2"));
    assert_eq!(pg_pos.params.len(), 2);
    assert_eq!(pg_pos.params[0].placeholder, "$1");
    assert_eq!(pg_pos.params[0].value, json!(5));
    assert_eq!(pg_pos.params[1].placeholder, "$2");
    assert_eq!(pg_pos.params[1].value, json!("2026-01-01"));

    // 3. INLINE mode emits typed CAST('2026-01-01' AS DATE)
    let pg_inline = compile_semantic_query(
        &pg_snap,
        &SemanticQuery {
            metrics: vec!["total_price".into()],
            filters: vec![FilterRequest {
                object_code: "order_date".into(),
                op: FilterOp::Eq,
                values: vec![json!("2026-01-01")],
            }],
            ..Default::default()
        },
        None,
    );
    assert_eq!(pg_inline.status, CompileStatus::Ok);
    assert!(pg_inline
        .sql
        .unwrap()
        .contains("CAST('2026-01-01' AS DATE)"));
    assert!(pg_inline.params.is_empty());

    // 4. MySQL POSITIONAL mode emits `?` placeholders and preserves backticked `price?usd`
    let my_snap = prepare_semantic_snapshot(make_ont("mysql"), schema, None).unwrap();
    let my_pos = compile_semantic_query(
        &my_snap,
        &SemanticQuery {
            metrics: vec!["total_price".into()],
            filters: vec![FilterRequest {
                object_code: "qty".into(),
                op: FilterOp::Eq,
                values: vec![json!(10)],
            }],
            parameter_mode: Some(ParameterMode::Positional),
            ..Default::default()
        },
        None,
    );
    assert_eq!(
        my_pos.status,
        CompileStatus::Ok,
        "diags: {:?}",
        my_pos.diagnostics
    );
    let my_sql = my_pos.sql.unwrap();
    assert!(my_sql.contains("`price?usd`"));
    assert!(my_sql.contains("t0.qty = ?"));
    assert_eq!(my_pos.params.len(), 1);
    assert_eq!(my_pos.params[0].placeholder, "?");
}

#[test]
fn multi_grain_aliases_formula_metrics_and_dialect_filter_where_lowering() {
    let schema = BTreeMap::from([
        (
            "ods.orders".into(),
            vec![
                "order_id".into(),
                "order_date".into(),
                "gross_amount".into(),
                "discount_amount".into(),
                "status".into(),
            ],
        ),
        (
            "ods.refunds".into(),
            vec![
                "refund_id".into(),
                "order_date".into(),
                "refund_amount".into(),
            ],
        ),
    ]);

    let make_ont = |dialect: &str| OntologySnapshot {
        schema_version: ONTOLOGY_SCHEMA_VERSION.into(),
        snapshot_id: format!("formula-filter-{dialect}"),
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
                logical_table_id: "lt_refunds".into(),
                table_role: TableRole::Fact,
                physical_relation: Some("ods.refunds".into()),
                custom_view_sql: None,
                logical_size: None,
            },
        ],
        objects: vec![
            SemanticObject {
                object_code: "gross_revenue".into(),
                object_type: ObjectType::Metric,
                max_sensitivity: Some("L1".into()),
                value_type: Some("NUMERIC".into()),
                spec: SemanticObjectSpec {
                    metric_kind: Some(MetricKind::Base),
                    aggregation: Some(AggregationKind::Sum),
                    default_filters: vec![FilterRequest {
                        object_code: "order_status".into(),
                        op: FilterOp::Eq,
                        values: vec![json!("PAID")],
                    }],
                    ..Default::default()
                },
            },
            SemanticObject {
                object_code: "discount_amount".into(),
                object_type: ObjectType::Metric,
                max_sensitivity: Some("L1".into()),
                value_type: Some("NUMERIC".into()),
                spec: SemanticObjectSpec {
                    metric_kind: Some(MetricKind::Base),
                    aggregation: Some(AggregationKind::Sum),
                    ..Default::default()
                },
            },
            SemanticObject {
                object_code: "completed_orders".into(),
                object_type: ObjectType::Metric,
                max_sensitivity: Some("L1".into()),
                value_type: Some("INTEGER".into()),
                spec: SemanticObjectSpec {
                    metric_kind: Some(MetricKind::Base),
                    aggregation: Some(AggregationKind::CountDistinct),
                    ..Default::default()
                },
            },
            SemanticObject {
                object_code: "refund_amount".into(),
                object_type: ObjectType::Metric,
                max_sensitivity: Some("L1".into()),
                value_type: Some("NUMERIC".into()),
                spec: SemanticObjectSpec {
                    metric_kind: Some(MetricKind::Base),
                    aggregation: Some(AggregationKind::Sum),
                    ..Default::default()
                },
            },
            SemanticObject {
                object_code: "net_aov".into(),
                object_type: ObjectType::Metric,
                max_sensitivity: Some("L1".into()),
                value_type: Some("DOUBLE".into()),
                spec: SemanticObjectSpec {
                    metric_kind: Some(MetricKind::Derived),
                    formula: Some("(gross_revenue - discount_amount) / completed_orders".into()),
                    allowed_dimensions: vec!["order_date".into()],
                    ..Default::default()
                },
            },
            SemanticObject {
                object_code: "order_date".into(),
                object_type: ObjectType::Dimension,
                max_sensitivity: Some("L1".into()),
                value_type: Some("DATE".into()),
                spec: Default::default(),
            },
            SemanticObject {
                object_code: "order_status".into(),
                object_type: ObjectType::Attribute,
                max_sensitivity: Some("L1".into()),
                value_type: Some("STRING".into()),
                spec: Default::default(),
            },
        ],
        mappings: vec![
            SemanticMapping {
                object_code: "gross_revenue".into(),
                mapping_role: MappingRole::Measure,
                logical_table_id: "lt_orders".into(),
                physical_column: Some("gross_amount".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "discount_amount".into(),
                mapping_role: MappingRole::Measure,
                logical_table_id: "lt_orders".into(),
                physical_column: Some("discount_amount".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "completed_orders".into(),
                mapping_role: MappingRole::Measure,
                logical_table_id: "lt_orders".into(),
                physical_column: Some("order_id".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "refund_amount".into(),
                mapping_role: MappingRole::Measure,
                logical_table_id: "lt_refunds".into(),
                physical_column: Some("refund_amount".into()),
                expression_sql: None,
                value_normalization: None,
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
                object_code: "order_status".into(),
                mapping_role: MappingRole::Filter,
                logical_table_id: "lt_orders".into(),
                physical_column: Some("status".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
        ],
        links: vec![],
        allowed_functions: vec![],
        extensions: BTreeMap::new(),
    };

    // 1. Postgres: FILTER (WHERE ...), formula safe division, and multi-grain YEAR + MONTH auto-aliases
    let pg_snap = prepare_semantic_snapshot(make_ont("postgres"), schema.clone(), None).unwrap();
    let pg_res = compile_semantic_query_with_options(
        &pg_snap,
        &SemanticQuery {
            metrics: vec!["net_aov".into()],
            dimensions: vec![
                DimensionRequest {
                    object_code: "order_date".into(),
                    time_grain: Some(TimeGrain::Year),
                    output_alias: None,
                },
                DimensionRequest {
                    object_code: "order_date".into(),
                    time_grain: Some(TimeGrain::Month),
                    output_alias: None,
                },
            ],
            ..Default::default()
        },
        None,
        &CompileOptions {
            compile_mode: CompileMode::StrictReadOnly,
            expected_policy_digest: None,
        },
    );
    assert_eq!(
        pg_res.status,
        CompileStatus::Ok,
        "diags: {:?}",
        pg_res.diagnostics
    );
    let pg_sql = pg_res.sql.unwrap();
    assert!(pg_sql.contains("AS order_date__year"), "SQL: {pg_sql}");
    assert!(pg_sql.contains("AS order_date__month"), "SQL: {pg_sql}");
    assert!(
        pg_sql.contains("SUM(t0.gross_amount) FILTER (WHERE t0.status = 'PAID')"),
        "SQL: {pg_sql}"
    );
    assert!(pg_sql.contains("NULLIF("), "SQL: {pg_sql}");
    assert!(pg_res
        .lineage
        .physical_columns
        .contains(&"ods.orders.gross_amount".to_string()));
    assert!(pg_res
        .lineage
        .physical_columns
        .contains(&"ods.orders.discount_amount".to_string()));
    assert!(pg_res
        .lineage
        .physical_columns
        .contains(&"ods.orders.order_id".to_string()));
    assert!(pg_res
        .lineage
        .physical_columns
        .contains(&"ods.orders.status".to_string()));

    // 2. MySQL: defaultFilters lowers to CASE WHEN ... THEN ... END (no FILTER clause)
    let my_snap = prepare_semantic_snapshot(make_ont("mysql"), schema.clone(), None).unwrap();
    let my_res = compile_semantic_query(
        &my_snap,
        &SemanticQuery {
            metrics: vec!["gross_revenue".into()],
            dimensions: vec![DimensionRequest {
                object_code: "order_date".into(),
                time_grain: Some(TimeGrain::Month),
                output_alias: Some("billing_month".into()),
            }],
            ..Default::default()
        },
        None,
    );
    assert_eq!(
        my_res.status,
        CompileStatus::Ok,
        "diags: {:?}",
        my_res.diagnostics
    );
    let my_sql = my_res.sql.unwrap();
    assert!(my_sql.contains("AS billing_month"));
    assert!(my_sql.contains("SUM(CASE WHEN t0.status = 'PAID' THEN t0.gross_amount END)"));
    assert!(!my_sql.contains("FILTER (WHERE"));

    // 3. 3-node formula cycle (a -> b -> c -> a) rejected with CYCLIC_DERIVED_METRIC
    let mut cyc_ont = make_ont("postgres");
    for (name, form) in [
        ("cyc_a", "cyc_b + 1"),
        ("cyc_b", "cyc_c * 2"),
        ("cyc_c", "cyc_a - 1"),
    ] {
        cyc_ont.objects.push(SemanticObject {
            object_code: name.into(),
            object_type: ObjectType::Metric,
            max_sensitivity: None,
            value_type: None,
            spec: SemanticObjectSpec {
                metric_kind: Some(MetricKind::Derived),
                formula: Some(form.into()),
                ..Default::default()
            },
        });
    }
    let cyc_err = prepare_semantic_snapshot(cyc_ont, schema, None).unwrap_err();
    assert!(cyc_err
        .diagnostics
        .iter()
        .any(|d| d.code == "CYCLIC_DERIVED_METRIC"));
}

#[test]
fn custom_view_select_star_exclude_and_default_schema_fail_closed() {
    let schema = BTreeMap::from([(
        "ehr.patients".into(),
        vec!["patient_id".into(), "gender".into(), "ssn".into()],
    )]);

    let mut policy = PolicySnapshot::new("pol-pii-ssn", "1.0.0");
    policy.profile = PolicyProfile::ReadOnly;
    policy.denied_labels = vec!["PII".into()];
    policy.enforce_column_acl = true;
    policy.relations.insert(
        "ehr.patients".into(),
        TrustedRelation {
            kind: "table".into(),
            columns: Some(vec!["patient_id".into(), "gender".into(), "ssn".into()]),
            column_labels: BTreeMap::from([("ssn".into(), vec!["PII".into()])]),
            ..Default::default()
        },
    );

    let make_view_ont = |view_sql: &str| OntologySnapshot {
        schema_version: ONTOLOGY_SCHEMA_VERSION.into(),
        snapshot_id: "cv-exclude-test".into(),
        dialect: "duckdb".into(),
        default_catalog: None,
        default_schema: Some("ehr".into()),
        logical_tables: vec![LogicalTable {
            logical_table_id: "lt_patients_clean".into(),
            table_role: TableRole::Fact,
            physical_relation: None,
            custom_view_sql: Some(view_sql.into()),
            logical_size: None,
        }],
        objects: vec![
            SemanticObject {
                object_code: "patient_cnt".into(),
                object_type: ObjectType::Metric,
                max_sensitivity: Some("L1".into()),
                value_type: Some("INTEGER".into()),
                spec: SemanticObjectSpec {
                    metric_kind: Some(MetricKind::Base),
                    aggregation: Some(AggregationKind::CountDistinct),
                    ..Default::default()
                },
            },
            SemanticObject {
                object_code: "gender".into(),
                object_type: ObjectType::Dimension,
                max_sensitivity: Some("L1".into()),
                value_type: Some("STRING".into()),
                spec: Default::default(),
            },
        ],
        mappings: vec![
            SemanticMapping {
                object_code: "patient_cnt".into(),
                mapping_role: MappingRole::Measure,
                logical_table_id: "lt_patients_clean".into(),
                physical_column: Some("patient_id".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "gender".into(),
                mapping_role: MappingRole::Desc,
                logical_table_id: "lt_patients_clean".into(),
                physical_column: Some("gender".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
        ],
        links: vec![],
        allowed_functions: vec![],
        extensions: BTreeMap::new(),
    };

    let principal = TrustedPrincipal {
        principal_id: "analyst-1".into(),
        tenant_id: Some("tenant-1".into()),
        roles: vec!["analyst".into()],
    };

    // 1. SELECT * EXCLUDE (ssn) FROM patients (resolved via defaultSchema="ehr") ALLOWS gender query
    let clean_snap = prepare_semantic_snapshot(
        make_view_ont("SELECT * EXCLUDE (ssn) FROM patients"),
        schema.clone(),
        Some(policy.clone()),
    )
    .unwrap();
    let ok = compile_semantic_query(
        &clean_snap,
        &SemanticQuery {
            metrics: vec!["patient_cnt".into()],
            dimensions: vec![DimensionRequest {
                object_code: "gender".into(),
                time_grain: None,
                output_alias: None,
            }],
            ..Default::default()
        },
        Some(&principal),
    );
    assert_eq!(
        ok.status,
        CompileStatus::Ok,
        "policy: {:?}, diags: {:?}",
        ok.policy_decision,
        ok.diagnostics
    );
    assert!(!ok
        .lineage
        .physical_columns
        .contains(&"ehr.patients.ssn".to_string()));

    // 2. SELECT * (without EXCLUDE) pulls ssn into wildcard lineage -> DENIED by PII policy
    let leaky_snap = prepare_semantic_snapshot(
        make_view_ont("SELECT * FROM patients"),
        schema.clone(),
        Some(policy.clone()),
    )
    .unwrap();
    let denied = compile_semantic_query(
        &leaky_snap,
        &SemanticQuery {
            metrics: vec!["patient_cnt".into()],
            dimensions: vec![DimensionRequest {
                object_code: "gender".into(),
                time_grain: None,
                output_alias: None,
            }],
            ..Default::default()
        },
        Some(&principal),
    );
    assert_eq!(denied.status, CompileStatus::Denied);
    assert!(!denied.policy_decision.allowed);

    // 3. SELECT * EXCLUDE (ssn) FROM patients WHERE ssn IS NOT NULL -> still DENIED (WHERE filter tracks ssn!)
    let where_ssn_snap = prepare_semantic_snapshot(
        make_view_ont("SELECT * EXCLUDE (ssn) FROM patients WHERE ssn IS NOT NULL"),
        schema.clone(),
        Some(policy),
    )
    .unwrap();
    let denied_where = compile_semantic_query(
        &where_ssn_snap,
        &SemanticQuery {
            metrics: vec!["patient_cnt".into()],
            ..Default::default()
        },
        Some(&principal),
    );
    assert_eq!(denied_where.status, CompileStatus::Denied);

    // 4. Unbound wildcard over relation absent from PhysicalSchema fails closed with CUSTOM_VIEW_LINEAGE_INCOMPLETE
    let unbound_err =
        prepare_semantic_snapshot(make_view_ont("SELECT * FROM mystery_table"), schema, None)
            .unwrap_err();
    assert!(unbound_err
        .diagnostics
        .iter()
        .any(|d| d.code == "CUSTOM_VIEW_LINEAGE_INCOMPLETE"));
}

#[test]
fn retrieve_semantic_context_respects_byte_budget_and_emits_input_required_hints() {
    let schema = BTreeMap::from([
        (
            "ods.orders".into(),
            vec![
                "order_id".into(),
                "customer_id".into(),
                "gross_amount".into(),
                "order_date".into(),
            ],
        ),
        (
            "dim.customers".into(),
            vec!["customer_id".into(), "region".into()],
        ),
    ]);
    let ont = OntologySnapshot {
        schema_version: ONTOLOGY_SCHEMA_VERSION.into(),
        snapshot_id: "ctx-slice-v1".into(),
        dialect: "postgres".into(),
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
                table_role: TableRole::Dimension,
                physical_relation: Some("dim.customers".into()),
                custom_view_sql: None,
                logical_size: None,
            },
        ],
        objects: vec![
            SemanticObject {
                object_code: "net_revenue".into(),
                object_type: ObjectType::Metric,
                max_sensitivity: Some("L1".into()),
                value_type: Some("NUMERIC".into()),
                spec: SemanticObjectSpec {
                    metric_kind: Some(MetricKind::Base),
                    aggregation: Some(AggregationKind::Sum),
                    allowed_dimensions: vec!["region".into()],
                    ..Default::default()
                },
            },
            SemanticObject {
                object_code: "region".into(),
                object_type: ObjectType::Dimension,
                max_sensitivity: Some("L1".into()),
                value_type: Some("STRING".into()),
                spec: Default::default(),
            },
            SemanticObject {
                object_code: "order_date".into(),
                object_type: ObjectType::Dimension,
                max_sensitivity: Some("L1".into()),
                value_type: Some("DATE".into()),
                spec: Default::default(),
            },
        ],
        mappings: vec![
            SemanticMapping {
                object_code: "net_revenue".into(),
                mapping_role: MappingRole::Measure,
                logical_table_id: "lt_orders".into(),
                physical_column: None,
                expression_sql: Some("gross_amount * 0.9".into()),
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "region".into(),
                mapping_role: MappingRole::Desc,
                logical_table_id: "lt_customers".into(),
                physical_column: Some("region".into()),
                expression_sql: None,
                value_normalization: None,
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
        ],
        links: vec![SemanticLink {
            from_logical_table_id: "lt_orders".into(),
            to_logical_table_id: "lt_customers".into(),
            link_type: None,
            cardinality: Cardinality::ManyToOne,
            join_specs: vec![JoinSpec {
                left_column: "customer_id".into(),
                right_column: "customer_id".into(),
                join_type: JoinType::Left,
            }],
            allocation_weight_column: None,
            join_cost: None,
        }],
        allowed_functions: vec![],
        extensions: BTreeMap::new(),
    };

    let snap = prepare_semantic_snapshot(ont, schema, None).unwrap();

    // 1. retrieve_semantic_context omits raw expressionSql by default and stays <= maxBytes
    let slice = retrieve_semantic_context(
        &snap,
        &SemanticContextRequest {
            query_hint: Some("monthly net revenue by region".into()),
            focus_objects: vec![],
            max_bytes: Some(1024),
            include_expressions: false,
        },
    );
    let serialized = serde_json::to_vec(&slice).unwrap();
    assert!(
        serialized.len() <= 1024,
        "serialized len: {}",
        serialized.len()
    );
    assert_eq!(slice.metrics[0].object_code, "net_revenue");
    assert!(slice.metrics[0].expression_sql.is_none());
    assert_eq!(slice.metrics[0].compatible_dimensions, vec!["region"]);

    // 2. Disallowed dimension emits structured inputRequired repair hint
    let err = compile_semantic_query(
        &snap,
        &SemanticQuery {
            metrics: vec!["net_revenue".into()],
            dimensions: vec![DimensionRequest {
                object_code: "order_date".into(),
                time_grain: None,
                output_alias: None,
            }],
            ..Default::default()
        },
        None,
    );
    assert_eq!(err.status, CompileStatus::Error);
    let hint = err.input_required.expect("inputRequired repair hint");
    assert_eq!(hint.reason_code, "DISALLOWED_DIMENSION");
    assert_eq!(hint.allowed_candidates, vec!["region"]);
}
