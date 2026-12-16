use serde_json::json;
use sqlward_policy::m6_policy::{PolicySnapshot, TrustedPrincipal};
use sqlward_semantic::*;
use std::collections::BTreeMap;

fn base_schema() -> PhysicalSchema {
    BTreeMap::from([
        (
            "ods.orders".into(),
            vec!["order_id".into(), "customer_id".into(), "amount".into()],
        ),
        (
            "dim.customers".into(),
            vec!["customer_id".into(), "region".into()],
        ),
    ])
}

fn base_ontology() -> OntologySnapshot {
    OntologySnapshot {
        schema_version: ONTOLOGY_SCHEMA_VERSION.into(),
        snapshot_id: "hardening-snap".into(),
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
                object_code: "revenue".into(),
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
                object_code: "region".into(),
                object_type: ObjectType::Dimension,
                max_sensitivity: Some("L1".into()),
                value_type: None,
                spec: Default::default(),
            },
        ],
        mappings: vec![
            SemanticMapping {
                object_code: "revenue".into(),
                mapping_role: MappingRole::Measure,
                logical_table_id: "lt_orders".into(),
                physical_column: Some("amount".into()),
                expression_sql: None,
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
    }
}

#[test]
fn rejects_missing_join_key_inconsistent_composite_join_mapping_ambiguity_and_metric_cycle() {
    // 1. Missing join key column
    let mut bad_join = base_ontology();
    bad_join.links[0].join_specs[0].left_column = "nonexistent_fk".into();
    let err = prepare_semantic_snapshot(bad_join, base_schema(), None).unwrap_err();
    assert!(err
        .diagnostics
        .iter()
        .any(|d| d.code == "INVALID_JOIN_KEY_COLUMN"));

    // 2. Inconsistent composite join type (LEFT + INNER)
    let mut bad_comp = base_ontology();
    bad_comp.links[0].join_specs.push(JoinSpec {
        left_column: "customer_id".into(),
        right_column: "customer_id".into(),
        join_type: JoinType::Inner,
    });
    let err = prepare_semantic_snapshot(bad_comp, base_schema(), None).unwrap_err();
    assert!(err
        .diagnostics
        .iter()
        .any(|d| d.code == "INCONSISTENT_COMPOSITE_JOIN_TYPE"));

    // 3. Equal-priority mapping ambiguity
    let mut ambig = base_ontology();
    ambig.mappings.push(SemanticMapping {
        object_code: "revenue".into(),
        mapping_role: MappingRole::Measure,
        logical_table_id: "lt_orders".into(),
        physical_column: Some("order_id".into()),
        expression_sql: None,
        value_normalization: None,
        priority: 100,
    });
    let err = prepare_semantic_snapshot(ambig, base_schema(), None).unwrap_err();
    assert!(err
        .diagnostics
        .iter()
        .any(|d| d.code == "AMBIGUOUS_SEMANTIC_MAPPING"));

    // 4. Cyclic derived metrics (m_a -> m_b -> m_a)
    let mut cyclic = base_ontology();
    cyclic.objects.push(SemanticObject {
        object_code: "m_a".into(),
        object_type: ObjectType::Metric,
        max_sensitivity: None,
        value_type: None,
        spec: SemanticObjectSpec {
            metric_kind: Some(MetricKind::Derived),
            numerator_object_code: Some("m_b".into()),
            denominator_object_code: Some("revenue".into()),
            ..Default::default()
        },
    });
    cyclic.objects.push(SemanticObject {
        object_code: "m_b".into(),
        object_type: ObjectType::Metric,
        max_sensitivity: None,
        value_type: None,
        spec: SemanticObjectSpec {
            metric_kind: Some(MetricKind::Derived),
            numerator_object_code: Some("m_a".into()),
            denominator_object_code: Some("revenue".into()),
            ..Default::default()
        },
    });
    let err = prepare_semantic_snapshot(cyclic, base_schema(), None).unwrap_err();
    assert!(err
        .diagnostics
        .iter()
        .any(|d| d.code == "CYCLIC_DERIVED_METRIC"));
}

#[test]
fn strict_executable_write_requires_policy_principal_and_fresh_digest_while_legacy_marks_not_evaluated(
) {
    let query = SemanticQuery {
        metrics: vec!["revenue".into()],
        dimensions: vec![DimensionRequest {
            object_code: "region".into(),
            time_grain: None,
            output_alias: None,
        }],
        ..Default::default()
    };

    // Policy-free legacy query mode succeeds with explicit NOT_EVALUATED_LEGACY_READ_ONLY status
    let snap_no_policy = prepare_semantic_snapshot(base_ontology(), base_schema(), None).unwrap();
    let legacy_res = compile_semantic_query(&snap_no_policy, &query, None);
    assert_eq!(legacy_res.status, CompileStatus::Ok);
    assert_eq!(
        legacy_res.policy_decision.evaluation_status,
        Some(PolicyEvaluationStatus::NotEvaluatedLegacyReadOnly)
    );

    // StrictExecutableWrite without policy => DENIED (sql absent!)
    let write_no_pol = compile_semantic_query_with_options(
        &snap_no_policy,
        &query,
        None,
        &CompileOptions {
            compile_mode: CompileMode::StrictExecutableWrite,
            expected_policy_digest: None,
        },
    );
    assert_eq!(write_no_pol.status, CompileStatus::Denied);
    assert!(write_no_pol.sql.is_none());
    assert_eq!(
        write_no_pol.policy_decision.evaluation_status,
        Some(PolicyEvaluationStatus::MissingPolicy)
    );
    assert!(write_no_pol
        .policy_decision
        .violations
        .iter()
        .any(|v| v.code == "MISSING_WRITE_POLICY"));

    // With PolicySnapshot attached: stale expectedPolicyDigest => DENIED (sql absent!)
    let policy: PolicySnapshot = serde_json::from_value(json!({
        "policyId": "pol-strict",
        "policyVersion": "1.0.0",
        "profile": "read-only",
        "deniedLabels": ["PII"],
        "allowedRoles": ["analyst"],
        "allowedTenants": ["t1"],
        "enforceColumnAcl": true,
        "relations": {
            "ods.orders": { "kind": "table", "columns": ["order_id", "customer_id", "amount"] },
            "dim.customers": { "kind": "table", "columns": ["customer_id", "region"] }
        }
    }))
    .unwrap();
    let snap_pol = prepare_semantic_snapshot(base_ontology(), base_schema(), Some(policy)).unwrap();
    let principal = TrustedPrincipal {
        principal_id: "u1".into(),
        tenant_id: Some("t1".into()),
        roles: vec!["analyst".into()],
    };

    let stale = compile_semantic_query_with_options(
        &snap_pol,
        &query,
        Some(&principal),
        &CompileOptions {
            compile_mode: CompileMode::StrictExecutableWrite,
            expected_policy_digest: Some("sha256:stale".into()),
        },
    );
    assert_eq!(stale.status, CompileStatus::Denied);
    assert!(stale.sql.is_none());
    assert_eq!(
        stale.policy_decision.evaluation_status,
        Some(PolicyEvaluationStatus::StalePolicyDigest)
    );

    // Matching digest + principal => EVALUATED_ALLOW
    let ok = compile_semantic_query_with_options(
        &snap_pol,
        &query,
        Some(&principal),
        &CompileOptions {
            compile_mode: CompileMode::StrictExecutableWrite,
            expected_policy_digest: snap_pol.policy_digest.clone(),
        },
    );
    assert_eq!(ok.status, CompileStatus::Ok);
    assert!(ok.sql.is_some());
    assert_eq!(
        ok.policy_decision.evaluation_status,
        Some(PolicyEvaluationStatus::EvaluatedAllow)
    );
    assert_eq!(ok.policy_decision.policy_digest, snap_pol.policy_digest);
}

#[test]
fn post_compile_binder_error_fails_closed_with_no_sql() {
    struct BrokenSqlEmitter;
    impl DialectEmitter for BrokenSqlEmitter {
        fn dialect_name(&self) -> &'static str {
            "postgres"
        }
        fn quote_ident(&self, ident: &str) -> String {
            ident.to_string()
        }
        fn render_time_grain(&self, expr_sql: &str, _grain: TimeGrain) -> String {
            expr_sql.to_string()
        }
        fn render_safe_divide(&self, num: &str, den: &str) -> String {
            format!("{num}/{den}")
        }
        fn emit_query(&self, _plan: &LogicalQueryPlan) -> Result<String, String> {
            // Empty SQL triggers binder Err(...) which previously would have been skipped by `if let Ok`
            Ok("   ".into())
        }
    }

    let snap = prepare_semantic_snapshot(base_ontology(), base_schema(), None).unwrap();
    let query = SemanticQuery {
        metrics: vec!["revenue".into()],
        ..Default::default()
    };
    let res = compile_semantic_query_with(&snap, &query, None, &StarJoinPlanner, &BrokenSqlEmitter);
    assert_eq!(res.status, CompileStatus::Error);
    assert!(res.sql.is_none());
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.code == "POST_COMPILE_BIND_ERROR"));
}
