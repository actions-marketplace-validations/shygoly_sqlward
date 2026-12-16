use serde_json::json;
use sqlward_policy::m6_policy::{PolicyProfile, PolicySnapshot, TrustedRelation};
use sqlward_semantic::*;
use std::collections::BTreeMap;

fn icu_schema() -> PhysicalSchema {
    BTreeMap::from([
        (
            "icu.hr_obs".into(),
            vec![
                "obs_id".into(),
                "stay_id".into(),
                "heart_rate".into(),
                "duration_hours".into(),
                "snapshot_date".into(),
            ],
        ),
        (
            "icu.stays".into(),
            vec![
                "stay_id".into(),
                "ward_id".into(),
                "bed_occupied".into(),
                "snapshot_date".into(),
            ],
        ),
        (
            "icu.wards".into(),
            vec!["ward_id".into(), "ward_name".into()],
        ),
        (
            "icu.stay_ward_transfers".into(),
            vec![
                "transfer_id".into(),
                "stay_id".into(),
                "transfer_ward".into(),
            ],
        ),
    ])
}

fn icu_ontology() -> OntologySnapshot {
    OntologySnapshot {
        schema_version: ONTOLOGY_SCHEMA_VERSION.into(),
        snapshot_id: "icu-weighting-golden-v1".into(),
        dialect: "postgres".into(),
        default_catalog: None,
        default_schema: None,
        logical_tables: vec![
            LogicalTable {
                logical_table_id: "lt_hr_obs".into(),
                table_role: TableRole::Fact,
                physical_relation: Some("icu.hr_obs".into()),
                custom_view_sql: None,
                logical_size: Some(1_000_000),
            },
            LogicalTable {
                logical_table_id: "lt_stays".into(),
                table_role: TableRole::Dimension,
                physical_relation: Some("icu.stays".into()),
                custom_view_sql: None,
                logical_size: Some(10_000),
            },
            LogicalTable {
                logical_table_id: "lt_wards".into(),
                table_role: TableRole::Lookup,
                physical_relation: Some("icu.wards".into()),
                custom_view_sql: None,
                logical_size: Some(100),
            },
            LogicalTable {
                logical_table_id: "lt_transfers".into(),
                table_role: TableRole::Dimension,
                physical_relation: Some("icu.stay_ward_transfers".into()),
                custom_view_sql: None,
                logical_size: Some(50_000),
            },
        ],
        objects: vec![
            SemanticObject {
                object_code: "metric.icu_hr_mean".into(),
                object_type: ObjectType::Metric,
                max_sensitivity: Some("L1".into()),
                value_type: None,
                spec: SemanticObjectSpec {
                    metric_kind: Some(MetricKind::Base),
                    aggregation: Some(AggregationKind::Avg),
                    weighting: Some(WeightingSpec {
                        mode: WeightingMode::EqualPerEntity,
                        unit_key_object_code: Some("dim.stay_id".into()),
                        outer_aggregation: Some(AggregationKind::Avg),
                        min_records_per_unit: Some(1),
                        weight_column: None,
                        weight_object_code: None,
                        require_positive_weight: true,
                    }),
                    ..Default::default()
                },
            },
            SemanticObject {
                object_code: "metric.icu_hr_twa".into(),
                object_type: ObjectType::Metric,
                max_sensitivity: Some("L1".into()),
                value_type: None,
                spec: SemanticObjectSpec {
                    metric_kind: Some(MetricKind::Base),
                    aggregation: Some(AggregationKind::Avg),
                    weighting: Some(WeightingSpec {
                        mode: WeightingMode::WeightedByColumn,
                        weight_column: Some("duration_hours".into()),
                        require_positive_weight: true,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            },
            SemanticObject {
                object_code: "metric.bed_occupancy".into(),
                object_type: ObjectType::Metric,
                max_sensitivity: Some("L1".into()),
                value_type: None,
                spec: SemanticObjectSpec {
                    metric_kind: Some(MetricKind::Base),
                    aggregation: Some(AggregationKind::Sum),
                    additivity: Some(Additivity::SemiAdditive),
                    non_additive_dimensions: vec!["dim.snapshot_date".into()],
                    ..Default::default()
                },
            },
            SemanticObject {
                object_code: "metric.bad_non_additive_sum".into(),
                object_type: ObjectType::Metric,
                max_sensitivity: Some("L1".into()),
                value_type: None,
                spec: SemanticObjectSpec {
                    metric_kind: Some(MetricKind::Base),
                    aggregation: Some(AggregationKind::Sum),
                    additivity: Some(Additivity::NonAdditive),
                    ..Default::default()
                },
            },
            SemanticObject {
                object_code: "dim.stay_id".into(),
                object_type: ObjectType::Dimension,
                max_sensitivity: Some("L1".into()),
                value_type: None,
                spec: Default::default(),
            },
            SemanticObject {
                object_code: "dim.ward".into(),
                object_type: ObjectType::Dimension,
                max_sensitivity: Some("L1".into()),
                value_type: None,
                spec: Default::default(),
            },
            SemanticObject {
                object_code: "dim.transfer_ward".into(),
                object_type: ObjectType::Dimension,
                max_sensitivity: Some("L1".into()),
                value_type: None,
                spec: Default::default(),
            },
            SemanticObject {
                object_code: "dim.snapshot_date".into(),
                object_type: ObjectType::Dimension,
                max_sensitivity: Some("L1".into()),
                value_type: None,
                spec: Default::default(),
            },
        ],
        mappings: vec![
            SemanticMapping {
                object_code: "metric.icu_hr_mean".into(),
                mapping_role: MappingRole::Measure,
                logical_table_id: "lt_hr_obs".into(),
                physical_column: Some("heart_rate".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "metric.icu_hr_twa".into(),
                mapping_role: MappingRole::Measure,
                logical_table_id: "lt_hr_obs".into(),
                physical_column: Some("heart_rate".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "metric.bed_occupancy".into(),
                mapping_role: MappingRole::Measure,
                logical_table_id: "lt_stays".into(),
                physical_column: Some("bed_occupied".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "metric.bad_non_additive_sum".into(),
                mapping_role: MappingRole::Measure,
                logical_table_id: "lt_stays".into(),
                physical_column: Some("bed_occupied".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "dim.stay_id".into(),
                mapping_role: MappingRole::Key,
                logical_table_id: "lt_stays".into(),
                physical_column: Some("stay_id".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "dim.ward".into(),
                mapping_role: MappingRole::Desc,
                logical_table_id: "lt_wards".into(),
                physical_column: Some("ward_name".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "dim.transfer_ward".into(),
                mapping_role: MappingRole::Desc,
                logical_table_id: "lt_transfers".into(),
                physical_column: Some("transfer_ward".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "dim.snapshot_date".into(),
                mapping_role: MappingRole::Time,
                logical_table_id: "lt_stays".into(),
                physical_column: Some("snapshot_date".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
        ],
        links: vec![
            SemanticLink {
                from_logical_table_id: "lt_hr_obs".into(),
                to_logical_table_id: "lt_stays".into(),
                link_type: Some("OF_STAY".into()),
                cardinality: Cardinality::ManyToOne,
                join_specs: vec![JoinSpec {
                    left_column: "stay_id".into(),
                    right_column: "stay_id".into(),
                    join_type: JoinType::Inner,
                }],
                allocation_weight_column: None,
                join_cost: None,
            },
            SemanticLink {
                from_logical_table_id: "lt_stays".into(),
                to_logical_table_id: "lt_wards".into(),
                link_type: Some("IN_WARD".into()),
                cardinality: Cardinality::ManyToOne,
                join_specs: vec![JoinSpec {
                    left_column: "ward_id".into(),
                    right_column: "ward_id".into(),
                    join_type: JoinType::Left,
                }],
                allocation_weight_column: None,
                join_cost: None,
            },
            SemanticLink {
                from_logical_table_id: "lt_stays".into(),
                to_logical_table_id: "lt_transfers".into(),
                link_type: Some("HAS_TRANSFERS".into()),
                cardinality: Cardinality::OneToMany,
                join_specs: vec![JoinSpec {
                    left_column: "stay_id".into(),
                    right_column: "stay_id".into(),
                    join_type: JoinType::Left,
                }],
                allocation_weight_column: None,
                join_cost: None,
            },
        ],
        allowed_functions: vec![],
        extensions: BTreeMap::new(),
    }
}

#[test]
fn icu_heart_rate_equal_weight_per_stay_two_stage_cte_prevents_96_36_bias() {
    let snap = prepare_semantic_snapshot(icu_ontology(), icu_schema(), None).unwrap();

    // 1. Slicing by coarser dimension `dim.ward` MUST lower to TWO_STAGE_WEIGHTED_CTE
    //    so Ward A yields equal-weight stay mean (100 + 60) / 2 = 80.0 instead of record-weighted 96.36.
    let res = compile_semantic_query_with_options(
        &snap,
        &SemanticQuery {
            metrics: vec!["metric.icu_hr_mean".into()],
            dimensions: vec![DimensionRequest {
                object_code: "dim.ward".into(),
                time_grain: None,
                output_alias: None,
            }],
            ..Default::default()
        },
        None,
        &CompileOptions {
            compile_mode: CompileMode::StrictReadOnly,
            expected_policy_digest: None,
        },
    );
    assert_eq!(
        res.status,
        CompileStatus::Ok,
        "diagnostics: {:?}",
        res.diagnostics
    );
    assert_eq!(res.plan_summary.strategy, "TWO_STAGE_WEIGHTED_CTE");
    assert_eq!(res.plan_summary.ctes, vec!["sw_unit_0"]);

    let sql = res.sql.expect("compiled SQL");
    assert!(sql.starts_with("WITH sw_unit_0 AS (SELECT "));
    assert!(sql.contains("AVG(t0.heart_rate) AS \"m_metric.icu_hr_mean\""));
    assert!(sql.contains("HAVING COUNT(t0.heart_rate) >= 1"));
    assert!(sql.contains("AVG(u0.\"m_metric.icu_hr_mean\") AS \"metric.icu_hr_mean\""));
    assert!(sql.contains("FROM sw_unit_0 AS u0 GROUP BY u0.d0"));
    assert!(res
        .lineage
        .physical_columns
        .contains(&"icu.hr_obs.heart_rate".to_string()));
    assert!(res
        .lineage
        .physical_columns
        .contains(&"icu.stays.stay_id".to_string()));
    assert!(res
        .lineage
        .physical_columns
        .contains(&"icu.wards.ward_name".to_string()));

    // 2. Querying at exact unit grain `dim.stay_id` stays single-stage STAR_JOIN + HAVING
    let stay_res = compile_semantic_query(
        &snap,
        &SemanticQuery {
            metrics: vec!["metric.icu_hr_mean".into()],
            dimensions: vec![DimensionRequest {
                object_code: "dim.stay_id".into(),
                time_grain: None,
                output_alias: None,
            }],
            ..Default::default()
        },
        None,
    );
    assert_eq!(stay_res.status, CompileStatus::Ok);
    assert_eq!(stay_res.plan_summary.strategy, "STAR_JOIN");
    let stay_sql = stay_res.sql.unwrap();
    assert!(!stay_sql.contains("sw_unit_0"));
    assert!(stay_sql.contains("HAVING COUNT(t0.heart_rate) >= 1"));

    // 3. Global scalar rollup (dimensions = []) also uses TWO_STAGE_WEIGHTED_CTE without outer GROUP BY
    let global_res = compile_semantic_query(
        &snap,
        &SemanticQuery {
            metrics: vec!["metric.icu_hr_mean".into()],
            ..Default::default()
        },
        None,
    );
    assert_eq!(global_res.status, CompileStatus::Ok);
    assert_eq!(global_res.plan_summary.strategy, "TWO_STAGE_WEIGHTED_CTE");
    let global_sql = global_res.sql.unwrap();
    assert!(global_sql.contains("FROM sw_unit_0 AS u0"));
    assert!(!global_sql.ends_with("GROUP BY u0.d0"));
}

#[test]
fn equal_per_entity_rejects_ambiguous_multi_valued_dimension_with_weight_unit_ambiguous() {
    let snap = prepare_semantic_snapshot(icu_ontology(), icu_schema(), None).unwrap();

    let res = compile_semantic_query(
        &snap,
        &SemanticQuery {
            metrics: vec!["metric.icu_hr_mean".into()],
            dimensions: vec![DimensionRequest {
                object_code: "dim.transfer_ward".into(),
                time_grain: None,
                output_alias: None,
            }],
            ..Default::default()
        },
        None,
    );
    assert_eq!(res.status, CompileStatus::Error);
    assert!(res.sql.is_none());
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.code == "WEIGHT_UNIT_AMBIGUOUS"));
}

#[test]
fn weighted_by_column_emits_safe_divide_and_enforces_weight_column_policy_lineage() {
    let mut policy = PolicySnapshot::new("pol-weight-phi", "1.0.0");
    policy.profile = PolicyProfile::ReadOnly;
    policy.denied_labels = vec!["PHI".into()];
    policy.enforce_column_acl = true;
    policy.relations.insert(
        "icu.hr_obs".into(),
        TrustedRelation {
            kind: "table".into(),
            columns: Some(vec![
                "obs_id".into(),
                "stay_id".into(),
                "heart_rate".into(),
                "duration_hours".into(),
                "snapshot_date".into(),
            ]),
            column_labels: BTreeMap::from([("duration_hours".into(), vec!["PHI".into()])]),
            ..Default::default()
        },
    );

    // Without policy: compiles cleanly with positive-weight safe divide
    let snap = prepare_semantic_snapshot(icu_ontology(), icu_schema(), None).unwrap();
    let res = compile_semantic_query_with_options(
        &snap,
        &SemanticQuery {
            metrics: vec!["metric.icu_hr_twa".into()],
            dimensions: vec![DimensionRequest {
                object_code: "dim.ward".into(),
                time_grain: None,
                output_alias: None,
            }],
            ..Default::default()
        },
        None,
        &CompileOptions {
            compile_mode: CompileMode::StrictReadOnly,
            expected_policy_digest: None,
        },
    );
    assert_eq!(
        res.status,
        CompileStatus::Ok,
        "diagnostics: {:?}",
        res.diagnostics
    );
    let sql = res.sql.unwrap();
    assert!(sql.contains("SUM(CASE WHEN (t0.duration_hours) > 0 AND (t0.heart_rate) IS NOT NULL THEN (t0.heart_rate) * (t0.duration_hours) END)"));
    assert!(sql.contains("NULLIF("));
    assert!(res
        .lineage
        .physical_columns
        .contains(&"icu.hr_obs.duration_hours".to_string()));

    // With PHI policy on weight column: MUST deny!
    let snap_pol = prepare_semantic_snapshot(icu_ontology(), icu_schema(), Some(policy)).unwrap();
    let denied = compile_semantic_query(
        &snap_pol,
        &SemanticQuery {
            metrics: vec!["metric.icu_hr_twa".into()],
            dimensions: vec![DimensionRequest {
                object_code: "dim.ward".into(),
                time_grain: None,
                output_alias: None,
            }],
            ..Default::default()
        },
        None,
    );
    assert_eq!(denied.status, CompileStatus::Denied);
    assert!(denied.sql.is_none());
    assert!(!denied.policy_decision.allowed);
}

#[test]
fn semi_additive_and_non_additive_guardrails_fail_closed() {
    let snap = prepare_semantic_snapshot(icu_ontology(), icu_schema(), None).unwrap();

    // 1. SEMI_ADDITIVE omitting snapshot_date -> BLOCKED
    let blocked_omit = compile_semantic_query(
        &snap,
        &SemanticQuery {
            metrics: vec!["metric.bed_occupancy".into()],
            dimensions: vec![DimensionRequest {
                object_code: "dim.ward".into(),
                time_grain: None,
                output_alias: None,
            }],
            ..Default::default()
        },
        None,
    );
    assert_eq!(blocked_omit.status, CompileStatus::Error);
    assert!(blocked_omit
        .diagnostics
        .iter()
        .any(|d| d.code == "SEMI_ADDITIVE_ROLLUP_BLOCKED"));

    // 2. SEMI_ADDITIVE with coarser timeGrain=MONTH -> BLOCKED
    let blocked_grain = compile_semantic_query(
        &snap,
        &SemanticQuery {
            metrics: vec!["metric.bed_occupancy".into()],
            dimensions: vec![DimensionRequest {
                object_code: "dim.snapshot_date".into(),
                time_grain: Some(TimeGrain::Month),
                output_alias: None,
            }],
            ..Default::default()
        },
        None,
    );
    assert_eq!(blocked_grain.status, CompileStatus::Error);
    assert!(blocked_grain
        .diagnostics
        .iter()
        .any(|d| d.code == "SEMI_ADDITIVE_ROLLUP_BLOCKED"));

    // 3. SEMI_ADDITIVE pinned with EQ filter -> ALLOWED
    let ok_pinned = compile_semantic_query(
        &snap,
        &SemanticQuery {
            metrics: vec!["metric.bed_occupancy".into()],
            dimensions: vec![DimensionRequest {
                object_code: "dim.ward".into(),
                time_grain: None,
                output_alias: None,
            }],
            filters: vec![FilterRequest {
                object_code: "dim.snapshot_date".into(),
                op: FilterOp::Eq,
                values: vec![json!("2026-01-15")],
            }],
            ..Default::default()
        },
        None,
    );
    assert_eq!(
        ok_pinned.status,
        CompileStatus::Ok,
        "diagnostics: {:?}",
        ok_pinned.diagnostics
    );

    // 4. NON_ADDITIVE raw SUM -> BLOCKED
    let blocked_na = compile_semantic_query(
        &snap,
        &SemanticQuery {
            metrics: vec!["metric.bad_non_additive_sum".into()],
            ..Default::default()
        },
        None,
    );
    assert_eq!(blocked_na.status, CompileStatus::Error);
    assert!(blocked_na
        .diagnostics
        .iter()
        .any(|d| d.code == "NON_ADDITIVE_SUM_BLOCKED"));
}

#[test]
fn kimball_bridge_allocation_weight_multiplies_sum_and_blocks_incompatible_metrics() {
    let schema = BTreeMap::from([
        (
            "fact.claims".into(),
            vec!["claim_id".into(), "billed_amount".into()],
        ),
        (
            "bridge.claim_diag".into(),
            vec![
                "claim_id".into(),
                "diag_id".into(),
                "allocation_weight".into(),
            ],
        ),
        (
            "dim.diagnoses".into(),
            vec!["diag_id".into(), "diag_name".into()],
        ),
    ]);

    let make_ont = |weight_col: Option<&str>| OntologySnapshot {
        schema_version: ONTOLOGY_SCHEMA_VERSION.into(),
        snapshot_id: "kimball-bridge-v1".into(),
        dialect: "postgres".into(),
        default_catalog: None,
        default_schema: None,
        logical_tables: vec![
            LogicalTable {
                logical_table_id: "lt_claims".into(),
                table_role: TableRole::Fact,
                physical_relation: Some("fact.claims".into()),
                custom_view_sql: None,
                logical_size: Some(100_000),
            },
            LogicalTable {
                logical_table_id: "lt_bridge".into(),
                table_role: TableRole::Bridge,
                physical_relation: Some("bridge.claim_diag".into()),
                custom_view_sql: None,
                logical_size: Some(250_000),
            },
            LogicalTable {
                logical_table_id: "lt_diag".into(),
                table_role: TableRole::Dimension,
                physical_relation: Some("dim.diagnoses".into()),
                custom_view_sql: None,
                logical_size: Some(5_000),
            },
        ],
        objects: vec![
            SemanticObject {
                object_code: "billed_total".into(),
                object_type: ObjectType::Metric,
                max_sensitivity: Some("L1".into()),
                value_type: None,
                spec: SemanticObjectSpec {
                    metric_kind: Some(MetricKind::Base),
                    aggregation: Some(AggregationKind::Sum),
                    ..Default::default()
                },
            },
            SemanticObject {
                object_code: "claim_cnt_distinct".into(),
                object_type: ObjectType::Metric,
                max_sensitivity: Some("L1".into()),
                value_type: None,
                spec: SemanticObjectSpec {
                    metric_kind: Some(MetricKind::Base),
                    aggregation: Some(AggregationKind::CountDistinct),
                    ..Default::default()
                },
            },
            SemanticObject {
                object_code: "diag_name".into(),
                object_type: ObjectType::Dimension,
                max_sensitivity: Some("L1".into()),
                value_type: None,
                spec: Default::default(),
            },
        ],
        mappings: vec![
            SemanticMapping {
                object_code: "billed_total".into(),
                mapping_role: MappingRole::Measure,
                logical_table_id: "lt_claims".into(),
                physical_column: Some("billed_amount".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "claim_cnt_distinct".into(),
                mapping_role: MappingRole::Measure,
                logical_table_id: "lt_claims".into(),
                physical_column: Some("claim_id".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "diag_name".into(),
                mapping_role: MappingRole::Desc,
                logical_table_id: "lt_diag".into(),
                physical_column: Some("diag_name".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
        ],
        links: vec![
            SemanticLink {
                from_logical_table_id: "lt_claims".into(),
                to_logical_table_id: "lt_bridge".into(),
                link_type: Some("HAS_DIAG_BRIDGE".into()),
                cardinality: Cardinality::OneToMany,
                join_specs: vec![JoinSpec {
                    left_column: "claim_id".into(),
                    right_column: "claim_id".into(),
                    join_type: JoinType::Left,
                }],
                allocation_weight_column: weight_col.map(str::to_string),
                join_cost: None,
            },
            SemanticLink {
                from_logical_table_id: "lt_bridge".into(),
                to_logical_table_id: "lt_diag".into(),
                link_type: Some("OF_DIAG".into()),
                cardinality: Cardinality::ManyToOne,
                join_specs: vec![JoinSpec {
                    left_column: "diag_id".into(),
                    right_column: "diag_id".into(),
                    join_type: JoinType::Left,
                }],
                allocation_weight_column: None,
                join_cost: None,
            },
        ],
        allowed_functions: vec![],
        extensions: BTreeMap::new(),
    };

    // 1. Weighted bridge + additive SUM -> OK with `* t1.allocation_weight`
    let snap = prepare_semantic_snapshot(make_ont(Some("allocation_weight")), schema.clone(), None)
        .unwrap();
    let ok = compile_semantic_query_with_options(
        &snap,
        &SemanticQuery {
            metrics: vec!["billed_total".into()],
            dimensions: vec![DimensionRequest {
                object_code: "diag_name".into(),
                time_grain: None,
                output_alias: None,
            }],
            ..Default::default()
        },
        None,
        &CompileOptions {
            compile_mode: CompileMode::StrictReadOnly,
            expected_policy_digest: None,
        },
    );
    assert_eq!(
        ok.status,
        CompileStatus::Ok,
        "diagnostics: {:?}",
        ok.diagnostics
    );
    let sql = ok.sql.unwrap();
    assert!(sql.contains("SUM((t0.billed_amount) * t1.allocation_weight)"));
    assert!(ok
        .lineage
        .physical_columns
        .contains(&"bridge.claim_diag.allocation_weight".to_string()));

    // 2. Weighted bridge + COUNT_DISTINCT -> fail closed BRIDGE_WEIGHT_UNSUPPORTED_FOR_METRIC
    let bad_metric = compile_semantic_query(
        &snap,
        &SemanticQuery {
            metrics: vec!["claim_cnt_distinct".into()],
            dimensions: vec![DimensionRequest {
                object_code: "diag_name".into(),
                time_grain: None,
                output_alias: None,
            }],
            ..Default::default()
        },
        None,
    );
    assert_eq!(bad_metric.status, CompileStatus::Error);
    assert!(bad_metric
        .diagnostics
        .iter()
        .any(|d| d.code == "BRIDGE_WEIGHT_UNSUPPORTED_FOR_METRIC"));

    // 3. Unweighted bridge -> still blocked with FANOUT_RISK_UNRESOLVED
    let snap_unweighted = prepare_semantic_snapshot(make_ont(None), schema.clone(), None).unwrap();
    let blocked = compile_semantic_query(
        &snap_unweighted,
        &SemanticQuery {
            metrics: vec!["billed_total".into()],
            dimensions: vec![DimensionRequest {
                object_code: "diag_name".into(),
                time_grain: None,
                output_alias: None,
            }],
            ..Default::default()
        },
        None,
    );
    assert_eq!(blocked.status, CompileStatus::Error);
    assert!(blocked
        .diagnostics
        .iter()
        .any(|d| d.code == "FANOUT_RISK_UNRESOLVED"));

    // 4. Invalid bridge weight column -> rejected at prepare time
    let err =
        prepare_semantic_snapshot(make_ont(Some("nonexistent_weight")), schema, None).unwrap_err();
    assert!(err
        .diagnostics
        .iter()
        .any(|d| d.code == "INVALID_BRIDGE_WEIGHT_COLUMN"));
}

#[test]
fn dijkstra_prefers_lower_join_cost_and_smaller_logical_size_table() {
    let schema = BTreeMap::from([
        ("fact.hr_raw".into(), vec!["stay_id".into(), "hr".into()]),
        (
            "fact.hr_stay_summary".into(),
            vec!["stay_id".into(), "hr".into()],
        ),
        (
            "dim.stays_wide".into(),
            vec!["stay_id".into(), "ward_id".into()],
        ),
        (
            "dim.stays_slim".into(),
            vec!["stay_id".into(), "ward_id".into()],
        ),
        (
            "dim.wards".into(),
            vec!["ward_id".into(), "ward_name".into()],
        ),
    ]);

    let ont = OntologySnapshot {
        schema_version: ONTOLOGY_SCHEMA_VERSION.into(),
        snapshot_id: "dijkstra-cost-v1".into(),
        dialect: "postgres".into(),
        default_catalog: None,
        default_schema: None,
        logical_tables: vec![
            LogicalTable {
                logical_table_id: "lt_hr_raw".into(),
                table_role: TableRole::Fact,
                physical_relation: Some("fact.hr_raw".into()),
                custom_view_sql: None,
                logical_size: Some(1_000_000),
            },
            LogicalTable {
                logical_table_id: "lt_hr_summary".into(),
                table_role: TableRole::Fact,
                physical_relation: Some("fact.hr_stay_summary".into()),
                custom_view_sql: None,
                logical_size: Some(500),
            },
            LogicalTable {
                logical_table_id: "lt_stays_a_expensive".into(),
                table_role: TableRole::Dimension,
                physical_relation: Some("dim.stays_wide".into()),
                custom_view_sql: None,
                logical_size: Some(500_000),
            },
            LogicalTable {
                logical_table_id: "lt_stays_z_cheap".into(),
                table_role: TableRole::Dimension,
                physical_relation: Some("dim.stays_slim".into()),
                custom_view_sql: None,
                logical_size: Some(100),
            },
            LogicalTable {
                logical_table_id: "lt_wards".into(),
                table_role: TableRole::Lookup,
                physical_relation: Some("dim.wards".into()),
                custom_view_sql: None,
                logical_size: Some(50),
            },
        ],
        objects: vec![
            SemanticObject {
                object_code: "hr_avg".into(),
                object_type: ObjectType::Metric,
                max_sensitivity: Some("L1".into()),
                value_type: None,
                spec: SemanticObjectSpec {
                    metric_kind: Some(MetricKind::Base),
                    aggregation: Some(AggregationKind::Avg),
                    ..Default::default()
                },
            },
            SemanticObject {
                object_code: "ward_name".into(),
                object_type: ObjectType::Dimension,
                max_sensitivity: Some("L1".into()),
                value_type: None,
                spec: Default::default(),
            },
        ],
        mappings: vec![
            // Equal priority (100), distinct logical_size -> MUST select lt_hr_summary (500 < 1_000_000)
            SemanticMapping {
                object_code: "hr_avg".into(),
                mapping_role: MappingRole::Measure,
                logical_table_id: "lt_hr_raw".into(),
                physical_column: Some("hr".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "hr_avg".into(),
                mapping_role: MappingRole::Measure,
                logical_table_id: "lt_hr_summary".into(),
                physical_column: Some("hr".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "ward_name".into(),
                mapping_role: MappingRole::Desc,
                logical_table_id: "lt_wards".into(),
                physical_column: Some("ward_name".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
        ],
        links: vec![
            // Lexicographically earlier path A has higher joinCost (10)
            SemanticLink {
                from_logical_table_id: "lt_hr_summary".into(),
                to_logical_table_id: "lt_stays_a_expensive".into(),
                link_type: None,
                cardinality: Cardinality::ManyToOne,
                join_specs: vec![JoinSpec {
                    left_column: "stay_id".into(),
                    right_column: "stay_id".into(),
                    join_type: JoinType::Left,
                }],
                allocation_weight_column: None,
                join_cost: Some(10),
            },
            SemanticLink {
                from_logical_table_id: "lt_stays_a_expensive".into(),
                to_logical_table_id: "lt_wards".into(),
                link_type: None,
                cardinality: Cardinality::ManyToOne,
                join_specs: vec![JoinSpec {
                    left_column: "ward_id".into(),
                    right_column: "ward_id".into(),
                    join_type: JoinType::Left,
                }],
                allocation_weight_column: None,
                join_cost: Some(10),
            },
            // Lexicographically later path Z has lower joinCost (1) and smaller logicalSize (100)
            SemanticLink {
                from_logical_table_id: "lt_hr_summary".into(),
                to_logical_table_id: "lt_stays_z_cheap".into(),
                link_type: None,
                cardinality: Cardinality::ManyToOne,
                join_specs: vec![JoinSpec {
                    left_column: "stay_id".into(),
                    right_column: "stay_id".into(),
                    join_type: JoinType::Left,
                }],
                allocation_weight_column: None,
                join_cost: Some(1),
            },
            SemanticLink {
                from_logical_table_id: "lt_stays_z_cheap".into(),
                to_logical_table_id: "lt_wards".into(),
                link_type: None,
                cardinality: Cardinality::ManyToOne,
                join_specs: vec![JoinSpec {
                    left_column: "ward_id".into(),
                    right_column: "ward_id".into(),
                    join_type: JoinType::Left,
                }],
                allocation_weight_column: None,
                join_cost: Some(1),
            },
        ],
        allowed_functions: vec![],
        extensions: BTreeMap::new(),
    };

    let snap = prepare_semantic_snapshot(ont, schema, None).unwrap();
    let res = compile_semantic_query(
        &snap,
        &SemanticQuery {
            metrics: vec!["hr_avg".into()],
            dimensions: vec![DimensionRequest {
                object_code: "ward_name".into(),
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
        "diagnostics: {:?}",
        res.diagnostics
    );
    let sql = res.sql.unwrap();
    assert!(sql.contains("FROM fact.hr_stay_summary AS t0"));
    assert!(sql.contains("dim.stays_slim"));
    assert!(!sql.contains("dim.stays_wide"));
}

#[test]
fn review_hardening_bridge_avg_derived_and_multifact_fail_closed() {
    // 1. Kimball BRIDGE + AVG MUST emit allocation-weighted average (SUM(x * w) / NULLIF(SUM(w), 0)), not AVG(x * w)
    let bridge_schema = BTreeMap::from([
        (
            "fact.claims".into(),
            vec!["claim_id".into(), "billed_amount".into()],
        ),
        (
            "bridge.claim_diag".into(),
            vec![
                "claim_id".into(),
                "diag_id".into(),
                "allocation_weight".into(),
            ],
        ),
        (
            "dim.diagnoses".into(),
            vec!["diag_id".into(), "diag_name".into()],
        ),
        (
            "dim.diag_subcodes".into(),
            vec!["diag_id".into(), "subcode".into()],
        ),
    ]);
    let bridge_ont = OntologySnapshot {
        schema_version: ONTOLOGY_SCHEMA_VERSION.into(),
        snapshot_id: "bridge-avg-hardening-v1".into(),
        dialect: "postgres".into(),
        default_catalog: None,
        default_schema: None,
        logical_tables: vec![
            LogicalTable {
                logical_table_id: "lt_claims".into(),
                table_role: TableRole::Fact,
                physical_relation: Some("fact.claims".into()),
                custom_view_sql: None,
                logical_size: None,
            },
            LogicalTable {
                logical_table_id: "lt_bridge".into(),
                table_role: TableRole::Bridge,
                physical_relation: Some("bridge.claim_diag".into()),
                custom_view_sql: None,
                logical_size: None,
            },
            LogicalTable {
                logical_table_id: "lt_diag".into(),
                table_role: TableRole::Dimension,
                physical_relation: Some("dim.diagnoses".into()),
                custom_view_sql: None,
                logical_size: None,
            },
            LogicalTable {
                logical_table_id: "lt_subcodes".into(),
                table_role: TableRole::Dimension,
                physical_relation: Some("dim.diag_subcodes".into()),
                custom_view_sql: None,
                logical_size: None,
            },
        ],
        objects: vec![
            SemanticObject {
                object_code: "billed_avg".into(),
                object_type: ObjectType::Metric,
                max_sensitivity: Some("L1".into()),
                value_type: None,
                spec: SemanticObjectSpec {
                    metric_kind: Some(MetricKind::Base),
                    aggregation: Some(AggregationKind::Avg),
                    ..Default::default()
                },
            },
            SemanticObject {
                object_code: "diag_name".into(),
                object_type: ObjectType::Dimension,
                max_sensitivity: Some("L1".into()),
                value_type: None,
                spec: Default::default(),
            },
            SemanticObject {
                object_code: "subcode".into(),
                object_type: ObjectType::Dimension,
                max_sensitivity: Some("L1".into()),
                value_type: None,
                spec: Default::default(),
            },
        ],
        mappings: vec![
            SemanticMapping {
                object_code: "billed_avg".into(),
                mapping_role: MappingRole::Measure,
                logical_table_id: "lt_claims".into(),
                physical_column: Some("billed_amount".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "diag_name".into(),
                mapping_role: MappingRole::Desc,
                logical_table_id: "lt_diag".into(),
                physical_column: Some("diag_name".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
            SemanticMapping {
                object_code: "subcode".into(),
                mapping_role: MappingRole::Desc,
                logical_table_id: "lt_subcodes".into(),
                physical_column: Some("subcode".into()),
                expression_sql: None,
                value_normalization: None,
                priority: 100,
            },
        ],
        links: vec![
            SemanticLink {
                from_logical_table_id: "lt_claims".into(),
                to_logical_table_id: "lt_bridge".into(),
                link_type: None,
                cardinality: Cardinality::OneToMany,
                join_specs: vec![JoinSpec {
                    left_column: "claim_id".into(),
                    right_column: "claim_id".into(),
                    join_type: JoinType::Left,
                }],
                allocation_weight_column: Some("allocation_weight".into()),
                join_cost: None,
            },
            SemanticLink {
                from_logical_table_id: "lt_bridge".into(),
                to_logical_table_id: "lt_diag".into(),
                link_type: None,
                cardinality: Cardinality::ManyToOne,
                join_specs: vec![JoinSpec {
                    left_column: "diag_id".into(),
                    right_column: "diag_id".into(),
                    join_type: JoinType::Left,
                }],
                allocation_weight_column: None,
                join_cost: None,
            },
            // Fan-out OUT OF bridge into non-bridge MUST remain blocked even if allocationWeightColumn is set
            SemanticLink {
                from_logical_table_id: "lt_bridge".into(),
                to_logical_table_id: "lt_subcodes".into(),
                link_type: None,
                cardinality: Cardinality::OneToMany,
                join_specs: vec![JoinSpec {
                    left_column: "diag_id".into(),
                    right_column: "diag_id".into(),
                    join_type: JoinType::Left,
                }],
                allocation_weight_column: Some("allocation_weight".into()),
                join_cost: None,
            },
        ],
        allowed_functions: vec![],
        extensions: BTreeMap::new(),
    };

    let b_snap = prepare_semantic_snapshot(bridge_ont, bridge_schema, None).unwrap();
    let avg_res = compile_semantic_query(
        &b_snap,
        &SemanticQuery {
            metrics: vec!["billed_avg".into()],
            dimensions: vec![DimensionRequest {
                object_code: "diag_name".into(),
                time_grain: None,
                output_alias: None,
            }],
            ..Default::default()
        },
        None,
    );
    assert_eq!(
        avg_res.status,
        CompileStatus::Ok,
        "diags: {:?}",
        avg_res.diagnostics
    );
    let avg_sql = avg_res.sql.unwrap();
    assert!(
        !avg_sql.contains("AVG("),
        "Bridge AVG must not use unweighted AVG(x * w): {avg_sql}"
    );
    assert!(avg_sql.contains("SUM(CASE WHEN (t1.allocation_weight) > 0 AND (t0.billed_amount) IS NOT NULL THEN (t0.billed_amount) * (t1.allocation_weight) END)"));
    assert!(avg_sql.contains("NULLIF("));

    // Outgoing 1:N fan-out from Bridge to NonBridge must still be blocked
    let out_fanout = compile_semantic_query(
        &b_snap,
        &SemanticQuery {
            metrics: vec!["billed_avg".into()],
            dimensions: vec![DimensionRequest {
                object_code: "subcode".into(),
                time_grain: None,
                output_alias: None,
            }],
            ..Default::default()
        },
        None,
    );
    assert_eq!(out_fanout.status, CompileStatus::Error);
    assert!(out_fanout
        .diagnostics
        .iter()
        .any(|d| d.code == "FANOUT_RISK_UNRESOLVED"));

    // 2. DERIVED metrics MUST NOT silently bypass EQUAL_PER_ENTITY or SEMI_ADDITIVE guardrails
    let mut ont = icu_ontology();
    ont.objects.push(SemanticObject {
        object_code: "metric.hr_to_twa_ratio".into(),
        object_type: ObjectType::Metric,
        max_sensitivity: Some("L1".into()),
        value_type: None,
        spec: SemanticObjectSpec {
            metric_kind: Some(MetricKind::Derived),
            numerator_object_code: Some("metric.icu_hr_mean".into()),
            denominator_object_code: Some("metric.icu_hr_twa".into()),
            ..Default::default()
        },
    });
    ont.objects.push(SemanticObject {
        object_code: "metric.bed_occ_ratio".into(),
        object_type: ObjectType::Metric,
        max_sensitivity: Some("L1".into()),
        value_type: None,
        spec: SemanticObjectSpec {
            metric_kind: Some(MetricKind::Derived),
            numerator_object_code: Some("metric.bed_occupancy".into()),
            denominator_object_code: Some("metric.bed_occupancy".into()),
            ..Default::default()
        },
    });
    let snap = prepare_semantic_snapshot(ont, icu_schema(), None).unwrap();

    let derived_eq = compile_semantic_query(
        &snap,
        &SemanticQuery {
            metrics: vec!["metric.hr_to_twa_ratio".into()],
            dimensions: vec![DimensionRequest {
                object_code: "dim.ward".into(),
                time_grain: None,
                output_alias: None,
            }],
            ..Default::default()
        },
        None,
    );
    assert_eq!(derived_eq.status, CompileStatus::Error);
    assert!(derived_eq
        .diagnostics
        .iter()
        .any(|d| d.code == "MIXED_WEIGHTING_UNITS_UNSUPPORTED"));

    let derived_semi = compile_semantic_query(
        &snap,
        &SemanticQuery {
            metrics: vec!["metric.bed_occ_ratio".into()],
            dimensions: vec![DimensionRequest {
                object_code: "dim.ward".into(),
                time_grain: None,
                output_alias: None,
            }],
            ..Default::default()
        },
        None,
    );
    assert_eq!(derived_semi.status, CompileStatus::Error);
    assert!(derived_semi
        .diagnostics
        .iter()
        .any(|d| d.code == "SEMI_ADDITIVE_ROLLUP_BLOCKED"));

    // 3. MULTI_FACT_CTE MUST fail closed when an EQUAL_PER_ENTITY metric is rolled up coarser than unit grain
    let mut mf_ont = icu_ontology();
    mf_ont.logical_tables[1].table_role = TableRole::Fact; // lt_stays as 2nd fact
    let mf_snap = prepare_semantic_snapshot(mf_ont, icu_schema(), None).unwrap();
    let mf_blocked = compile_semantic_query(
        &mf_snap,
        &SemanticQuery {
            metrics: vec!["metric.icu_hr_mean".into(), "metric.bed_occupancy".into()],
            dimensions: vec![DimensionRequest {
                object_code: "dim.ward".into(),
                time_grain: None,
                output_alias: None,
            }],
            filters: vec![FilterRequest {
                object_code: "dim.snapshot_date".into(),
                op: FilterOp::Eq,
                values: vec![json!("2026-01-15")],
            }],
            planner_mode: Some(PlannerMode::MultiFactCte),
            ..Default::default()
        },
        None,
    );
    assert_eq!(mf_blocked.status, CompileStatus::Error);
    assert!(mf_blocked
        .diagnostics
        .iter()
        .any(|d| d.code == "MIXED_WEIGHTING_UNITS_UNSUPPORTED"));

    // 4. Prepare-time validation rejects ambiguous weightColumn + weightObjectCode and weighting on DERIVED
    let mut bad_ont = icu_ontology();
    bad_ont.objects.push(SemanticObject {
        object_code: "metric.ambiguous_weight".into(),
        object_type: ObjectType::Metric,
        max_sensitivity: Some("L1".into()),
        value_type: None,
        spec: SemanticObjectSpec {
            metric_kind: Some(MetricKind::Base),
            aggregation: Some(AggregationKind::Avg),
            weighting: Some(WeightingSpec {
                mode: WeightingMode::WeightedByColumn,
                weight_column: Some("duration_hours".into()),
                weight_object_code: Some("dim.stay_id".into()),
                ..Default::default()
            }),
            ..Default::default()
        },
    });
    bad_ont.mappings.push(SemanticMapping {
        object_code: "metric.ambiguous_weight".into(),
        mapping_role: MappingRole::Measure,
        logical_table_id: "lt_hr_obs".into(),
        physical_column: Some("heart_rate".into()),
        expression_sql: None,
        value_normalization: None,
        priority: 100,
    });
    let err = prepare_semantic_snapshot(bad_ont, icu_schema(), None).unwrap_err();
    assert!(err
        .diagnostics
        .iter()
        .any(|d| d.code == "INVALID_WEIGHTING_SPEC"));
}
