use serde_json::json;
use sqlward_semantic_core::*;
use std::collections::BTreeMap;

#[test]
fn architecture_dependency_boundary_has_no_reverse_edges() {
    let manifest = include_str!("../Cargo.toml");
    for forbidden in [
        "sqlward-semantic\"",
        "sqlward-semantic ",
        "sqlward-policy",
        "sqlward-adapters",
        "sqlward-worker",
        "polyglot-sql",
    ] {
        assert!(
            !manifest.contains(forbidden),
            "sqlward-semantic-core must not depend on `{forbidden}`"
        );
    }
}

#[test]
fn typed_catalog_rejects_nullable_string_to_non_null_integer_and_preserves_quoted_legacy() {
    let target_col = CatalogColumn {
        name: "age".into(),
        quoted: false,
        raw_type: Some("INTEGER".into()),
        data_type: None,
        nullable: Some(false),
        has_default: Some(false),
        is_generated: Some(false),
        completeness: Some(CatalogCompleteness::Complete),
        sensitivity_labels: vec![],
    };

    // Nullable VARCHAR -> NOT NULL INTEGER without validated cast => rejected with actionable diagnostics
    let report = check_target_assignment(
        "postgres",
        Some(&parse_dialect_type("postgres", "VARCHAR(32)")),
        Some(true),
        &target_col,
        false,
    );
    assert!(!report.compatible);
    assert_eq!(
        report.type_compatibility,
        TypeCompatibility::RequiresExplicitCast
    );
    let codes: Vec<&str> = report.diagnostics.iter().map(|d| d.code.as_str()).collect();
    assert!(codes.contains(&"TARGET_TYPE_CAST_REQUIRED"));
    assert!(codes.contains(&"TARGET_NULLABILITY_VIOLATION"));

    // Precision/scale widening & timezone sensitivity
    assert_eq!(
        check_type_compatibility(
            Some(&parse_dialect_type("postgres", "DECIMAL(10, 2)")),
            Some(&parse_dialect_type("postgres", "DECIMAL(12, 4)")),
        ),
        TypeCompatibility::WideningSafe
    );
    assert_eq!(
        check_type_compatibility(
            Some(&parse_dialect_type("postgres", "DECIMAL(10, 4)")),
            Some(&parse_dialect_type("postgres", "DECIMAL(10, 2)")),
        ),
        TypeCompatibility::RequiresExplicitCast
    );
    assert_eq!(
        check_type_compatibility(
            Some(&parse_dialect_type("postgres", "TIMESTAMPTZ")),
            Some(&parse_dialect_type("postgres", "TIMESTAMP")),
        ),
        TypeCompatibility::RequiresExplicitCast
    );

    // Generated target column & unknown metadata fail-closed
    let gen_col = CatalogColumn {
        is_generated: Some(true),
        ..target_col.clone()
    };
    let gen_rep = check_target_assignment(
        "postgres",
        Some(&CanonicalDataType::Integer { bits: Some(32) }),
        Some(false),
        &gen_col,
        false,
    );
    assert!(!gen_rep.compatible);
    assert!(gen_rep
        .diagnostics
        .iter()
        .any(|d| d.code == "TARGET_COLUMN_GENERATED"));

    // Legacy names-only catalog preserves quoted mixed-case PG identity without inventing types or keys
    let legacy: PhysicalSchema = BTreeMap::from([(
        "public.\"PatientRecords\"".into(),
        vec!["\"PatientId\"".into(), "mrn".into()],
    )]);
    let adapted = TypedSchemaCatalog::from_legacy_physical_schema("legacy-pg", "postgres", &legacy);
    assert_eq!(
        adapted.completeness,
        CatalogCompleteness::IncompleteLegacyNamesOnly
    );
    let tbl = adapted
        .find_table("public.\"PatientRecords\"")
        .expect("exact quoted mixed-case table preserved");
    assert_eq!(
        tbl.completeness,
        CatalogCompleteness::IncompleteLegacyNamesOnly
    );
    assert!(tbl.primary_key.is_empty());
    let pid = tbl
        .find_column("PatientId", true, "postgres")
        .expect("quoted mixed-case column preserved");
    assert!(pid.data_type.is_none());
    assert!(pid.nullable.is_none());

    // Unknown metadata must NOT prove write compatibility
    let unk = check_target_assignment("postgres", None, Some(false), pid, false);
    assert!(!unk.compatible);
    assert_eq!(unk.type_compatibility, TypeCompatibility::UnknownMetadata);
    assert!(unk
        .diagnostics
        .iter()
        .any(|d| d.code == "TARGET_TYPE_METADATA_UNKNOWN"));
    assert!(unk
        .diagnostics
        .iter()
        .any(|d| d.code == "TARGET_NULLABILITY_UNKNOWN"));
}

#[test]
fn decoupled_ontology_supports_multiple_independent_mappings_and_v1_roundtrip_guards() {
    let ontology = OntologyDefinition {
        schema_version: DECOUPLED_SCHEMA_VERSION.into(),
        ontology_id: "clinical-core".into(),
        version: "1.0.0".into(),
        default_catalog: None,
        default_schema: None,
        entities: vec![OntologyEntity {
            entity_id: "Patient".into(),
            name: "Patient".into(),
            identity_attributes: vec!["patient_id".into()],
            description: None,
        }],
        events: vec![],
        attributes: vec![OntologyAttribute {
            attribute_id: "patient_id".into(),
            owner_id: Some("Patient".into()),
            object_type: ObjectType::Dimension,
            semantic_type: Some("identifier".into()),
            value_type: None,
            unit: None,
            max_sensitivity: Some("L3".into()),
            analytics_spec: None,
        }],
        semantic_types: vec!["identifier".into()],
        relations: vec![],
        units: BTreeMap::new(),
        constraints: vec![],
        allowed_functions: vec![],
        analytics_extensions: BTreeMap::new(),
    };
    let ont_digest = ontology.canonical_digest().unwrap();

    // Two distinct catalogs (Hospital A Postgres vs Hospital B DuckDB) bind to the SAME Patient ontology
    let cat_a = TypedSchemaCatalog::from_legacy_physical_schema(
        "hosp-a",
        "postgres",
        &BTreeMap::from([("ehr.patients".into(), vec!["pat_id".into()])]),
    );
    let cat_b = TypedSchemaCatalog::from_legacy_physical_schema(
        "hosp-b",
        "duckdb",
        &BTreeMap::from([("raw.person".into(), vec!["person_id".into()])]),
    );

    let map_a = SemanticMappingSet {
        schema_version: DECOUPLED_SCHEMA_VERSION.into(),
        mapping_set_id: "map-a".into(),
        version: "1.0.0".into(),
        ontology_id: ontology.ontology_id.clone(),
        ontology_digest: ont_digest.clone(),
        catalog_id: cat_a.catalog_id.clone(),
        catalog_digest: cat_a.canonical_digest().unwrap(),
        direction: MappingDirection::Read,
        table_bindings: vec![TableBinding {
            binding_id: "tb_pat_a".into(),
            table_role: TableRole::Dimension,
            target_entity_or_event_id: Some("Patient".into()),
            physical_relation: Some("ehr.patients".into()),
            custom_view_sql: None,
        }],
        field_mappings: vec![FieldMapping {
            mapping_id: "fm_a1".into(),
            attribute_id: "patient_id".into(),
            mapping_role: MappingRole::Key,
            binding_id: "tb_pat_a".into(),
            direction: MappingDirection::Read,
            physical_column: Some("pat_id".into()),
            expression_sql: None,
            value_normalization: None,
            priority: 100,
        }],
        physical_links: vec![],
    };

    let map_b = SemanticMappingSet {
        schema_version: DECOUPLED_SCHEMA_VERSION.into(),
        mapping_set_id: "map-b".into(),
        version: "1.0.0".into(),
        ontology_id: ontology.ontology_id.clone(),
        ontology_digest: ont_digest.clone(),
        catalog_id: cat_b.catalog_id.clone(),
        catalog_digest: cat_b.canonical_digest().unwrap(),
        direction: MappingDirection::Read,
        table_bindings: vec![TableBinding {
            binding_id: "tb_pat_b".into(),
            table_role: TableRole::Dimension,
            target_entity_or_event_id: Some("Patient".into()),
            physical_relation: Some("raw.person".into()),
            custom_view_sql: None,
        }],
        field_mappings: vec![FieldMapping {
            mapping_id: "fm_b1".into(),
            attribute_id: "patient_id".into(),
            mapping_role: MappingRole::Key,
            binding_id: "tb_pat_b".into(),
            direction: MappingDirection::Read,
            physical_column: Some("person_id".into()),
            expression_sql: None,
            value_normalization: None,
            priority: 100,
        }],
        physical_links: vec![],
    };

    let rep_a = validate_mapping_set(&ontology, &cat_a, &map_a);
    let rep_b = validate_mapping_set(&ontology, &cat_b, &map_b);
    assert!(rep_a.valid, "map_a failed: {:?}", rep_a.diagnostics);
    assert!(rep_b.valid, "map_b failed: {:?}", rep_b.diagnostics);
    assert_eq!(rep_a.ontology_digest, rep_b.ontology_digest);

    // Stale digest rejected
    let mut stale_map = map_a.clone();
    stale_map.ontology_digest =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".into();
    let stale_rep = validate_mapping_set(&ontology, &cat_a, &stale_map);
    assert!(!stale_rep.valid);
    assert!(stale_rep
        .diagnostics
        .iter()
        .any(|d| d.code == "STALE_ONTOLOGY_DIGEST"));

    // Write direction cannot be silently lowered to v1
    let mut write_map = map_a.clone();
    write_map.direction = MappingDirection::Write;
    let err = to_legacy_v1_snapshot(&ontology, &cat_a, &write_map).unwrap_err();
    assert!(err.iter().any(|d| d.code == "UNSUPPORTED_V1_LOWERING"));

    // Valid read-only v1 round-trip succeeds cleanly
    let lowered = to_legacy_v1_snapshot(&ontology, &cat_a, &map_a).expect("read-only v1 lowering");
    assert_eq!(lowered.dialect, "postgres");
    assert_eq!(lowered.objects.len(), 1);
    let (o2, c2, m2) = from_legacy_v1_snapshot(&lowered, &cat_a.to_legacy_physical_schema());
    assert!(validate_mapping_set(&o2, &c2, &m2).valid);
}

#[test]
fn relational_plan_ir_validates_types_absent_columns_and_lowers_deterministically() {
    let catalog = TypedSchemaCatalog {
        schema_version: TYPED_CATALOG_SCHEMA_VERSION.into(),
        catalog_id: "sales-cat".into(),
        source_system_id: "dw".into(),
        dialect: "postgres".into(),
        case_policy: None,
        completeness: CatalogCompleteness::Complete,
        tables: vec![
            CatalogTable {
                qualified_name: "ods.orders".into(),
                schema_name: Some("ods".into()),
                table_name: Some("orders".into()),
                quoted: false,
                completeness: CatalogCompleteness::Complete,
                columns: vec![
                    CatalogColumn {
                        name: "order_id".into(),
                        quoted: false,
                        raw_type: Some("BIGINT".into()),
                        data_type: Some(CanonicalDataType::Integer { bits: Some(64) }),
                        nullable: Some(false),
                        has_default: Some(false),
                        is_generated: Some(false),
                        completeness: Some(CatalogCompleteness::Complete),
                        sensitivity_labels: vec![],
                    },
                    CatalogColumn {
                        name: "customer_id".into(),
                        quoted: false,
                        raw_type: Some("INTEGER".into()),
                        data_type: Some(CanonicalDataType::Integer { bits: Some(32) }),
                        nullable: Some(false),
                        has_default: Some(false),
                        is_generated: Some(false),
                        completeness: Some(CatalogCompleteness::Complete),
                        sensitivity_labels: vec![],
                    },
                    CatalogColumn {
                        name: "amount".into(),
                        quoted: false,
                        raw_type: Some("DECIMAL(12,2)".into()),
                        data_type: Some(CanonicalDataType::Decimal {
                            precision: Some(12),
                            scale: Some(2),
                        }),
                        nullable: Some(false),
                        has_default: Some(false),
                        is_generated: Some(false),
                        completeness: Some(CatalogCompleteness::Complete),
                        sensitivity_labels: vec![],
                    },
                ],
                primary_key: vec!["order_id".into()],
                unique_keys: vec![],
                foreign_keys: vec![],
                sensitivity_labels: vec![],
            },
            CatalogTable {
                qualified_name: "dim.customers".into(),
                schema_name: Some("dim".into()),
                table_name: Some("customers".into()),
                quoted: false,
                completeness: CatalogCompleteness::Complete,
                columns: vec![
                    CatalogColumn {
                        name: "customer_id".into(),
                        quoted: false,
                        raw_type: Some("INTEGER".into()),
                        data_type: Some(CanonicalDataType::Integer { bits: Some(32) }),
                        nullable: Some(false),
                        has_default: Some(false),
                        is_generated: Some(false),
                        completeness: Some(CatalogCompleteness::Complete),
                        sensitivity_labels: vec![],
                    },
                    CatalogColumn {
                        name: "region".into(),
                        quoted: false,
                        raw_type: Some("VARCHAR(32)".into()),
                        data_type: Some(CanonicalDataType::String {
                            max_length: Some(32),
                        }),
                        nullable: Some(true),
                        has_default: Some(false),
                        is_generated: Some(false),
                        completeness: Some(CatalogCompleteness::Complete),
                        sensitivity_labels: vec![],
                    },
                ],
                primary_key: vec!["customer_id".into()],
                unique_keys: vec![],
                foreign_keys: vec![],
                sensitivity_labels: vec![],
            },
        ],
        provenance: None,
    };

    let build_plan = |dialect: &str, right_key_type: CanonicalDataType| RelationalPlanIr {
        schema_version: RELATIONAL_PLAN_IR_VERSION.into(),
        plan_id: "rev-by-region".into(),
        dialect: dialect.into(),
        root_node_id: "agg_1".into(),
        nodes: vec![
            PlanNode {
                node_id: "scan_orders".into(),
                op: PlanOp::Scan {
                    relation: "ods.orders".into(),
                    alias: Some("o".into()),
                },
                output_schema: vec![
                    PlanColumn {
                        col_id: "c_cust_l".into(),
                        name: "customer_id".into(),
                        data_type: Some(CanonicalDataType::Integer { bits: Some(32) }),
                        nullable: Some(false),
                        source_columns: vec![],
                    },
                    PlanColumn {
                        col_id: "c_amt".into(),
                        name: "amount".into(),
                        data_type: Some(CanonicalDataType::Decimal {
                            precision: Some(12),
                            scale: Some(2),
                        }),
                        nullable: Some(false),
                        source_columns: vec![],
                    },
                ],
                provenance: None,
            },
            PlanNode {
                node_id: "scan_cust".into(),
                op: PlanOp::Scan {
                    relation: "dim.customers".into(),
                    alias: Some("c".into()),
                },
                output_schema: vec![
                    PlanColumn {
                        col_id: "c_cust_r".into(),
                        name: "customer_id".into(),
                        data_type: Some(right_key_type),
                        nullable: Some(false),
                        source_columns: vec![],
                    },
                    PlanColumn {
                        col_id: "c_region".into(),
                        name: "region".into(),
                        data_type: Some(CanonicalDataType::String {
                            max_length: Some(32),
                        }),
                        nullable: Some(true),
                        source_columns: vec![],
                    },
                ],
                provenance: None,
            },
            PlanNode {
                node_id: "filter_orders".into(),
                op: PlanOp::Filter {
                    input: "scan_orders".into(),
                    predicate: TypedExpr::Predicate {
                        op: PredicateOp::Gt,
                        left: Box::new(TypedExpr::Column {
                            node_id: "scan_orders".into(),
                            col_id: "c_amt".into(),
                            name: "amount".into(),
                            data_type: Some(CanonicalDataType::Decimal {
                                precision: Some(12),
                                scale: Some(2),
                            }),
                        }),
                        right: Some(Box::new(TypedExpr::Literal {
                            value: json!(0),
                            data_type: Some(CanonicalDataType::Integer { bits: Some(32) }),
                        })),
                    },
                },
                output_schema: vec![
                    PlanColumn {
                        col_id: "c_cust_l".into(),
                        name: "customer_id".into(),
                        data_type: Some(CanonicalDataType::Integer { bits: Some(32) }),
                        nullable: Some(false),
                        source_columns: vec![],
                    },
                    PlanColumn {
                        col_id: "c_amt".into(),
                        name: "amount".into(),
                        data_type: Some(CanonicalDataType::Decimal {
                            precision: Some(12),
                            scale: Some(2),
                        }),
                        nullable: Some(false),
                        source_columns: vec![],
                    },
                ],
                provenance: None,
            },
            PlanNode {
                node_id: "join_1".into(),
                op: PlanOp::Join {
                    left: "filter_orders".into(),
                    right: "scan_cust".into(),
                    join_type: JoinType::Left,
                    on_keys: vec![JoinKeyPair {
                        left_col_id: "c_cust_l".into(),
                        right_col_id: "c_cust_r".into(),
                        null_safe: true,
                    }],
                    cardinality: Some(Cardinality::ManyToOne),
                    grain: vec!["customer_id".into()],
                },
                output_schema: vec![
                    PlanColumn {
                        col_id: "c_region".into(),
                        name: "region".into(),
                        data_type: Some(CanonicalDataType::String {
                            max_length: Some(32),
                        }),
                        nullable: Some(true),
                        source_columns: vec![],
                    },
                    PlanColumn {
                        col_id: "c_amt".into(),
                        name: "amount".into(),
                        data_type: Some(CanonicalDataType::Decimal {
                            precision: Some(12),
                            scale: Some(2),
                        }),
                        nullable: Some(false),
                        source_columns: vec![],
                    },
                ],
                provenance: None,
            },
            PlanNode {
                node_id: "agg_1".into(),
                op: PlanOp::Aggregate {
                    input: "join_1".into(),
                    group_by: vec![ProjectItem {
                        col_id: "out_region".into(),
                        alias: "region".into(),
                        expr: TypedExpr::Column {
                            node_id: "join_1".into(),
                            col_id: "c_region".into(),
                            name: "region".into(),
                            data_type: Some(CanonicalDataType::String {
                                max_length: Some(32),
                            }),
                        },
                    }],
                    aggregates: vec![ProjectItem {
                        col_id: "out_rev".into(),
                        alias: "total_rev".into(),
                        expr: TypedExpr::Aggregate {
                            func: AggregationKind::Sum,
                            expr: Box::new(TypedExpr::Column {
                                node_id: "join_1".into(),
                                col_id: "c_amt".into(),
                                name: "amount".into(),
                                data_type: Some(CanonicalDataType::Decimal {
                                    precision: Some(12),
                                    scale: Some(2),
                                }),
                            }),
                            distinct: false,
                            return_type: Some(CanonicalDataType::Decimal {
                                precision: Some(18),
                                scale: Some(2),
                            }),
                        },
                    }],
                    grain: vec!["region".into()],
                },
                output_schema: vec![
                    PlanColumn {
                        col_id: "out_region".into(),
                        name: "region".into(),
                        data_type: Some(CanonicalDataType::String {
                            max_length: Some(32),
                        }),
                        nullable: Some(true),
                        source_columns: vec![],
                    },
                    PlanColumn {
                        col_id: "out_rev".into(),
                        name: "total_rev".into(),
                        data_type: Some(CanonicalDataType::Decimal {
                            precision: Some(18),
                            scale: Some(2),
                        }),
                        nullable: Some(true),
                        source_columns: vec![],
                    },
                ],
                provenance: None,
            },
        ],
        provenance: BTreeMap::new(),
    };

    // Valid Postgres & MySQL deterministic lowering with IR lineage
    let pg = lower_relational_plan(
        &build_plan("postgres", CanonicalDataType::Integer { bits: Some(32) }),
        Some(&catalog),
    );
    assert_eq!(pg.status, "OK", "pg errors: {:?}", pg.diagnostics);
    let pg_sql = pg.sql.as_deref().unwrap();
    assert!(pg_sql.contains("IS NOT DISTINCT FROM"));
    assert!(pg_sql.contains("GROUP BY region"));
    assert!(pg.column_lineage["out_rev"].contains(&"ods.orders.amount".to_string()));
    assert!(pg.column_lineage["out_rev"].contains(&"ir:agg_1:out_rev".to_string()));

    let my = lower_relational_plan(
        &build_plan("mysql", CanonicalDataType::Integer { bits: Some(32) }),
        None,
    );
    assert_eq!(my.status, "OK");
    assert!(my.sql.as_deref().unwrap().contains("<=>"));

    // Incompatible join key types rejected with node & column diagnostics
    let bad_types = lower_relational_plan(
        &build_plan(
            "postgres",
            CanonicalDataType::String {
                max_length: Some(32),
            },
        ),
        Some(&catalog),
    );
    assert_eq!(bad_types.status, "ERROR");
    assert!(bad_types.sql.is_none());
    assert!(bad_types
        .diagnostics
        .iter()
        .any(|d| d.code == "PLAN_JOIN_KEY_TYPE_MISMATCH"));

    // Unsupported operator is explicit and non-executable
    let unsupported_plan = RelationalPlanIr {
        schema_version: RELATIONAL_PLAN_IR_VERSION.into(),
        plan_id: "unsupported-op".into(),
        dialect: "postgres".into(),
        root_node_id: "u1".into(),
        nodes: vec![PlanNode {
            node_id: "u1".into(),
            op: PlanOp::Unsupported {
                kind: "LATERAL_UNNEST".into(),
                reason: "Not yet supported in relational lowering".into(),
            },
            output_schema: vec![],
            provenance: None,
        }],
        provenance: BTreeMap::new(),
    };
    let u_res = lower_relational_plan(&unsupported_plan, None);
    assert_eq!(u_res.status, "ERROR");
    assert!(u_res.sql.is_none());
    assert!(u_res
        .diagnostics
        .iter()
        .any(|d| d.code == "PLAN_UNSUPPORTED_OPERATOR"));
}
