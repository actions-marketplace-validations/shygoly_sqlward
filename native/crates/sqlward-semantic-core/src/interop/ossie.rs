//! Version-isolated offline Apache Ossie (`0.2.x` profile) importer.
//!
//! Converts a supported Apache Ossie JSON document into `SqlWard`'s decoupled
//! `(OntologyDefinition, SemanticMappingSet)` and v1 `OntologySnapshot` + `PhysicalSchema`
//! without connecting to external systems or silently dropping unsupported constructs.

use crate::canonical::canonical_sha256_digest;
use crate::ontology::{from_legacy_v1_snapshot, OntologyDefinition, SemanticMappingSet};
use crate::v1::{
    AggregationKind, Cardinality, FilterOp, FilterRequest, JoinSpec, JoinType, LogicalTable,
    MappingRole, MetricKind, ObjectType, OntologySnapshot, PhysicalSchema, SemanticDiagnostic,
    SemanticLink, SemanticMapping, SemanticObject, SemanticObjectSpec, TableRole,
    ONTOLOGY_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const APACHE_OSSIE_SUPPORTED_PROFILE: &str = "0.2.x";

const UNSUPPORTED_METRIC_KEYS: &[&str] = &[
    "window",
    "windowSpec",
    "window_spec",
    "cumulative",
    "semiAdditive",
    "semi_additive",
    "nonAdditive",
    "non_additive",
    "conversion",
    "offsetWindow",
    "offset_window",
];

const UNSUPPORTED_DATASET_KEYS: &[&str] = &[
    "window",
    "windowSpec",
    "semiAdditive",
    "semi_additive",
    "federated",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OssieImportStatus {
    Ok,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OssieImportResult {
    pub status: OssieImportStatus,
    pub profile_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ontology_definition: Option<OntologyDefinition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping_set: Option<SemanticMappingSet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ontology_snapshot: Option<OntologySnapshot>,
    #[serde(default)]
    pub physical_schema: PhysicalSchema,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_digest: Option<String>,
    pub diagnostics: Vec<SemanticDiagnostic>,
}

fn error_import(diagnostics: Vec<SemanticDiagnostic>) -> OssieImportResult {
    OssieImportResult {
        status: OssieImportStatus::Error,
        profile_version: APACHE_OSSIE_SUPPORTED_PROFILE.to_string(),
        ontology_definition: None,
        mapping_set: None,
        ontology_snapshot: None,
        physical_schema: BTreeMap::new(),
        snapshot_digest: None,
        diagnostics,
    }
}

fn unsupported(path: impl Into<String>, message: impl Into<String>) -> SemanticDiagnostic {
    let pointer = path.into();
    SemanticDiagnostic::error("UNSUPPORTED_OSSIE_CONSTRUCT", message.into())
        .with_details(json!({ "path": pointer }))
}

fn str_field<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(s) = obj.get(*k).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn parse_table_role(raw: Option<&str>, has_metrics: bool) -> Result<TableRole, String> {
    match raw.map(|s| s.trim().to_ascii_uppercase()).as_deref() {
        None => Ok(if has_metrics {
            TableRole::Fact
        } else {
            TableRole::Dimension
        }),
        Some("FACT") | Some("EVENT") => Ok(TableRole::Fact),
        Some("DIMENSION") | Some("ENTITY") => Ok(TableRole::Dimension),
        Some("LOOKUP") => Ok(TableRole::Lookup),
        Some("BRIDGE") => Ok(TableRole::Bridge),
        Some(other) => Err(format!("unsupported Ossie dataset role `{other}`")),
    }
}

fn parse_aggregation(raw: &str) -> Result<AggregationKind, String> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "SUM" => Ok(AggregationKind::Sum),
        "COUNT" => Ok(AggregationKind::Count),
        "COUNT_DISTINCT" | "COUNTDISTINCT" => Ok(AggregationKind::CountDistinct),
        "AVG" | "AVERAGE" | "MEAN" => Ok(AggregationKind::Avg),
        "MIN" => Ok(AggregationKind::Min),
        "MAX" => Ok(AggregationKind::Max),
        other => Err(format!("unsupported Ossie aggregation `{other}`")),
    }
}

fn parse_cardinality(raw: &str) -> Result<Cardinality, String> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "1:1" | "ONE_TO_ONE" | "ONE-TO-ONE" => Ok(Cardinality::OneToOne),
        "N:1" | "MANY_TO_ONE" | "MANY-TO-ONE" => Ok(Cardinality::ManyToOne),
        "1:N" | "ONE_TO_MANY" | "ONE-TO-MANY" => Ok(Cardinality::OneToMany),
        "N:M" | "MANY_TO_MANY" | "MANY-TO-MANY" => Ok(Cardinality::ManyToMany),
        other => Err(format!(
            "unsupported Ossie relationship cardinality `{other}`"
        )),
    }
}

fn parse_filter_op(raw: &str) -> Result<FilterOp, String> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "EQ" | "=" | "==" => Ok(FilterOp::Eq),
        "NEQ" | "!=" | "<>" => Ok(FilterOp::Neq),
        "GT" | ">" => Ok(FilterOp::Gt),
        "GTE" | ">=" => Ok(FilterOp::Gte),
        "LT" | "<" => Ok(FilterOp::Lt),
        "LTE" | "<=" => Ok(FilterOp::Lte),
        "IN" => Ok(FilterOp::In),
        "NOT_IN" => Ok(FilterOp::NotIn),
        "LIKE" => Ok(FilterOp::Like),
        "IS_NULL" => Ok(FilterOp::IsNull),
        "IS_NOT_NULL" => Ok(FilterOp::IsNotNull),
        other => Err(format!("unsupported Ossie filter op `{other}`")),
    }
}

fn parse_mapping_role(raw: Option<&str>, is_time: bool, is_key: bool) -> MappingRole {
    match raw.map(|s| s.trim().to_ascii_uppercase()).as_deref() {
        Some("KEY") | Some("PRIMARY_KEY") => MappingRole::Key,
        Some("TIME") | Some("DATE") | Some("TIMESTAMP") => MappingRole::Time,
        Some("FILTER") => MappingRole::Filter,
        Some("MEASURE") => MappingRole::Measure,
        Some("DESC") | Some("ATTRIBUTE") | Some("DIMENSION") => MappingRole::Desc,
        _ if is_key => MappingRole::Key,
        _ if is_time => MappingRole::Time,
        _ => MappingRole::Desc,
    }
}

fn parse_filters(
    arr: &[Value],
    base_ptr: &str,
    diagnostics: &mut Vec<SemanticDiagnostic>,
) -> Vec<FilterRequest> {
    let mut out = Vec::new();
    for (idx, item) in arr.iter().enumerate() {
        let ptr = format!("{base_ptr}/{idx}");
        let Some(obj) = item.as_object() else {
            diagnostics.push(unsupported(&ptr, "Ossie filter entry must be an object"));
            continue;
        };
        let Some(code) = str_field(obj, &["objectCode", "field", "dimension", "column"]) else {
            diagnostics.push(unsupported(&ptr, "Ossie filter missing field/objectCode"));
            continue;
        };
        let Some(op_raw) = str_field(obj, &["op", "operator"]) else {
            diagnostics.push(unsupported(&ptr, "Ossie filter missing op/operator"));
            continue;
        };
        let op = match parse_filter_op(op_raw) {
            Ok(o) => o,
            Err(msg) => {
                diagnostics.push(unsupported(format!("{ptr}/op"), msg));
                continue;
            }
        };
        let values = if let Some(vals) = obj.get("values").and_then(Value::as_array) {
            vals.clone()
        } else if let Some(v) = obj.get("value") {
            vec![v.clone()]
        } else {
            Vec::new()
        };
        out.push(FilterRequest {
            object_code: code.to_string(),
            op,
            values,
        });
    }
    out
}

/// Offline Apache Ossie (`0.2.x` profile) importer producing decoupled `(OntologyDefinition,
/// SemanticMappingSet)` and v1 `OntologySnapshot` + `PhysicalSchema`.
pub fn import_apache_ossie(model: &Value, dialect: &str) -> OssieImportResult {
    let mut diagnostics: Vec<SemanticDiagnostic> = Vec::new();
    let Some(root) = model.as_object() else {
        return error_import(vec![unsupported(
            "/",
            "Apache Ossie model must be a JSON object",
        )]);
    };

    // Check optional spec/version pin
    if let Some(ver) = str_field(root, &["specVersion", "ossieVersion", "version"]) {
        if !ver.starts_with("0.2") {
            diagnostics.push(unsupported(
                "/specVersion",
                format!(
                    "Unsupported Apache Ossie profile version `{ver}`; supported profile is `{APACHE_OSSIE_SUPPORTED_PROFILE}`"
                ),
            ));
        }
    }

    let model_id = str_field(root, &["id", "name", "modelId", "semanticModel"])
        .unwrap_or("ossie-imported-model")
        .to_string();
    let default_catalog =
        str_field(root, &["defaultCatalog", "default_catalog"]).map(str::to_string);
    let default_schema = str_field(root, &["defaultSchema", "default_schema"]).map(str::to_string);

    let Some(datasets) = root.get("datasets").and_then(Value::as_array) else {
        return error_import(vec![unsupported(
            "/datasets",
            "Apache Ossie model requires a non-empty `datasets` array",
        )]);
    };
    if datasets.is_empty() {
        return error_import(vec![unsupported(
            "/datasets",
            "Apache Ossie model `datasets` array cannot be empty",
        )]);
    }

    let mut logical_tables: Vec<LogicalTable> = Vec::new();
    let mut objects: Vec<SemanticObject> = Vec::new();
    let mut object_codes: BTreeSet<String> = BTreeSet::new();
    let mut mappings: Vec<SemanticMapping> = Vec::new();
    let mut links: Vec<SemanticLink> = Vec::new();
    let mut physical_schema: PhysicalSchema = BTreeMap::new();
    let mut dataset_to_lt: BTreeMap<String, String> = BTreeMap::new();
    let mut dataset_to_rel: BTreeMap<String, String> = BTreeMap::new();

    for (ds_idx, ds_val) in datasets.iter().enumerate() {
        let ds_ptr = format!("/datasets/{ds_idx}");
        let Some(ds) = ds_val.as_object() else {
            diagnostics.push(unsupported(&ds_ptr, "dataset entry must be an object"));
            continue;
        };
        for bad_k in UNSUPPORTED_DATASET_KEYS {
            if ds
                .get(*bad_k)
                .is_some_and(|v| !v.is_null() && v != &Value::Bool(false))
            {
                diagnostics.push(unsupported(
                    format!("{ds_ptr}/{bad_k}"),
                    format!("Unsupported Apache Ossie dataset construct `{bad_k}`"),
                ));
            }
        }
        let Some(ds_name) = str_field(ds, &["name", "id"]) else {
            diagnostics.push(unsupported(&ds_ptr, "dataset missing `name` or `id`"));
            continue;
        };
        let physical_rel = str_field(ds, &["source", "table", "physicalRelation", "relation"])
            .unwrap_or(ds_name)
            .to_string();
        let custom_view_sql = str_field(ds, &["customViewSql", "sql"]).map(str::to_string);
        let ds_metrics = ds.get("metrics").and_then(Value::as_array);
        let has_metrics = ds_metrics.map(|m| !m.is_empty()).unwrap_or(false);
        let table_role = match parse_table_role(str_field(ds, &["role", "tableRole"]), has_metrics)
        {
            Ok(r) => r,
            Err(msg) => {
                diagnostics.push(unsupported(format!("{ds_ptr}/role"), msg));
                continue;
            }
        };

        let lt_id = format!("lt_{ds_name}");
        dataset_to_lt.insert(ds_name.to_string(), lt_id.clone());
        dataset_to_rel.insert(ds_name.to_string(), physical_rel.clone());
        logical_tables.push(LogicalTable {
            logical_table_id: lt_id.clone(),
            table_role,
            physical_relation: if custom_view_sql.is_some() {
                None
            } else {
                Some(physical_rel.clone())
            },
            custom_view_sql,
            logical_size: ds.get("logicalSize").and_then(Value::as_u64),
        });

        let schema_cols = physical_schema.entry(physical_rel.clone()).or_default();

        // Import explicit `columns` list if declared on dataset
        if let Some(cols) = ds.get("columns").and_then(Value::as_array) {
            for c in cols {
                let col_name = c.as_str().or_else(|| {
                    c.as_object()
                        .and_then(|o| str_field(o, &["name", "column"]))
                });
                if let Some(cn) = col_name {
                    if !schema_cols.iter().any(|x| x.eq_ignore_ascii_case(cn)) {
                        schema_cols.push(cn.to_string());
                    }
                }
            }
        }

        // Import `fields` and `dimensions`
        for section in ["fields", "dimensions"] {
            if let Some(arr) = ds.get(section).and_then(Value::as_array) {
                for (f_idx, f_val) in arr.iter().enumerate() {
                    let f_ptr = format!("{ds_ptr}/{section}/{f_idx}");
                    let Some(f_obj) = f_val.as_object() else {
                        diagnostics.push(unsupported(
                            &f_ptr,
                            "field/dimension entry must be an object",
                        ));
                        continue;
                    };
                    if let Some(bad_k) = UNSUPPORTED_METRIC_KEYS.iter().find(|k| {
                        f_obj
                            .get(**k)
                            .is_some_and(|v| !v.is_null() && v != &Value::Bool(false))
                    }) {
                        diagnostics.push(unsupported(
                            format!("{f_ptr}/{bad_k}"),
                            format!("Unsupported Apache Ossie field construct `{bad_k}`"),
                        ));
                        continue;
                    }
                    let Some(code) = str_field(f_obj, &["name", "id", "objectCode"]) else {
                        diagnostics.push(unsupported(&f_ptr, "field/dimension missing `name`"));
                        continue;
                    };
                    let expr = str_field(f_obj, &["expression", "expressionSql", "expr"]);
                    let col = str_field(f_obj, &["column", "physicalColumn"])
                        .or(if expr.is_none() { Some(code) } else { None });
                    if let Some(cn) = col {
                        if !schema_cols.iter().any(|x| x.eq_ignore_ascii_case(cn)) {
                            schema_cols.push(cn.to_string());
                        }
                    }
                    let value_type =
                        str_field(f_obj, &["valueType", "dataType", "data_type", "type"])
                            .filter(|t| {
                                !matches!(
                                    t.to_ascii_uppercase().as_str(),
                                    "DIMENSION" | "ATTRIBUTE" | "TIME" | "CATEGORICAL"
                                )
                            })
                            .map(|t| t.to_ascii_uppercase());
                    let is_time = str_field(f_obj, &["type", "dimensionType", "role"])
                        .map(|t| {
                            matches!(
                                t.to_ascii_uppercase().as_str(),
                                "TIME" | "DATE" | "TIMESTAMP"
                            )
                        })
                        .unwrap_or(false)
                        || matches!(
                            value_type.as_deref(),
                            Some("DATE" | "TIMESTAMP" | "TIMESTAMPTZ")
                        );
                    let is_key = f_obj
                        .get("primaryKey")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                        || f_obj
                            .get("isPrimaryKey")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                    let role = parse_mapping_role(
                        str_field(f_obj, &["mappingRole", "role"]),
                        is_time,
                        is_key,
                    );
                    let obj_type = if section == "dimensions"
                        || f_obj
                            .get("dimension")
                            .and_then(Value::as_bool)
                            .unwrap_or(false)
                        || is_time
                        || is_key
                    {
                        ObjectType::Dimension
                    } else {
                        ObjectType::Attribute
                    };

                    if object_codes.insert(code.to_string()) {
                        objects.push(SemanticObject {
                            object_code: code.to_string(),
                            object_type: obj_type,
                            max_sensitivity: str_field(f_obj, &["maxSensitivity", "sensitivity"])
                                .map(str::to_string),
                            value_type,
                            spec: SemanticObjectSpec::default(),
                        });
                    }
                    mappings.push(SemanticMapping {
                        object_code: code.to_string(),
                        mapping_role: role,
                        logical_table_id: lt_id.clone(),
                        physical_column: col.map(str::to_string),
                        expression_sql: expr.map(str::to_string),
                        value_normalization: None,
                        priority: 100,
                    });
                }
            }
        }

        // Import dataset-scoped `metrics`
        if let Some(m_arr) = ds_metrics {
            import_metrics_array(
                m_arr,
                &format!("{ds_ptr}/metrics"),
                Some((ds_name, &lt_id)),
                &dataset_to_lt,
                &dataset_to_rel,
                &mut physical_schema,
                &mut object_codes,
                &mut objects,
                &mut mappings,
                &mut diagnostics,
            );
        }
    }

    // Import top-level `metrics`
    if let Some(m_arr) = root.get("metrics").and_then(Value::as_array) {
        import_metrics_array(
            m_arr,
            "/metrics",
            None,
            &dataset_to_lt,
            &dataset_to_rel,
            &mut physical_schema,
            &mut object_codes,
            &mut objects,
            &mut mappings,
            &mut diagnostics,
        );
    }

    // Import `relationships` (single & composite keys)
    if let Some(rels) = root.get("relationships").and_then(Value::as_array) {
        for (r_idx, r_val) in rels.iter().enumerate() {
            let r_ptr = format!("/relationships/{r_idx}");
            let Some(r_obj) = r_val.as_object() else {
                diagnostics.push(unsupported(&r_ptr, "relationship entry must be an object"));
                continue;
            };
            if let Some(rel_type) = str_field(r_obj, &["relationshipType", "type"]) {
                let u = rel_type.to_ascii_uppercase();
                if !matches!(
                    u.as_str(),
                    "EQUI" | "EQUALITY" | "FOREIGN_KEY" | "JOIN" | "RELATIONAL"
                ) {
                    diagnostics.push(unsupported(
                        format!("{r_ptr}/type"),
                        format!("Unsupported Apache Ossie relationship type `{rel_type}`"),
                    ));
                    continue;
                }
            }
            if r_obj.get("expression").is_some() || r_obj.get("condition").is_some() {
                diagnostics.push(unsupported(
                    format!("{r_ptr}/expression"),
                    "Unsupported Apache Ossie non-equi expression relationship",
                ));
                continue;
            }
            let Some(from_ds) = str_field(
                r_obj,
                &["from", "fromDataset", "from_dataset", "leftDataset"],
            ) else {
                diagnostics.push(unsupported(&r_ptr, "relationship missing `from` dataset"));
                continue;
            };
            let Some(to_ds) = str_field(r_obj, &["to", "toDataset", "to_dataset", "rightDataset"])
            else {
                diagnostics.push(unsupported(&r_ptr, "relationship missing `to` dataset"));
                continue;
            };
            let Some(from_lt) = dataset_to_lt.get(from_ds) else {
                diagnostics.push(unsupported(
                    format!("{r_ptr}/from"),
                    format!("relationship references unknown dataset `{from_ds}`"),
                ));
                continue;
            };
            let Some(to_lt) = dataset_to_lt.get(to_ds) else {
                diagnostics.push(unsupported(
                    format!("{r_ptr}/to"),
                    format!("relationship references unknown dataset `{to_ds}`"),
                ));
                continue;
            };
            let card_raw = str_field(r_obj, &["cardinality"]).unwrap_or("N:1");
            let cardinality = match parse_cardinality(card_raw) {
                Ok(c) => c,
                Err(msg) => {
                    diagnostics.push(unsupported(format!("{r_ptr}/cardinality"), msg));
                    continue;
                }
            };
            let join_type = match str_field(r_obj, &["joinType", "join_type"])
                .map(|s| s.to_ascii_uppercase())
                .as_deref()
            {
                Some("INNER") => JoinType::Inner,
                Some("LEFT") | None => JoinType::Left,
                Some(other) => {
                    diagnostics.push(unsupported(
                        format!("{r_ptr}/joinType"),
                        format!("Unsupported Apache Ossie joinType `{other}`"),
                    ));
                    continue;
                }
            };

            let mut join_specs = Vec::new();
            if let Some(keys_arr) = r_obj
                .get("keys")
                .or_else(|| r_obj.get("joinKeys"))
                .or_else(|| r_obj.get("on"))
                .and_then(Value::as_array)
            {
                for (k_idx, kv) in keys_arr.iter().enumerate() {
                    let k_ptr = format!("{r_ptr}/keys/{k_idx}");
                    let Some(ko) = kv.as_object() else {
                        diagnostics.push(unsupported(
                            &k_ptr,
                            "relationship key entry must be an object",
                        ));
                        continue;
                    };
                    let left_col =
                        str_field(ko, &["left", "fromColumn", "from_column", "leftColumn"]);
                    let right_col =
                        str_field(ko, &["right", "toColumn", "to_column", "rightColumn"]);
                    match (left_col, right_col) {
                        (Some(lc), Some(rc)) => {
                            if let Some(rel) = dataset_to_rel.get(from_ds) {
                                let cols = physical_schema.entry(rel.clone()).or_default();
                                if !cols.iter().any(|x| x.eq_ignore_ascii_case(lc)) {
                                    cols.push(lc.to_string());
                                }
                            }
                            if let Some(rel) = dataset_to_rel.get(to_ds) {
                                let cols = physical_schema.entry(rel.clone()).or_default();
                                if !cols.iter().any(|x| x.eq_ignore_ascii_case(rc)) {
                                    cols.push(rc.to_string());
                                }
                            }
                            join_specs.push(JoinSpec {
                                left_column: lc.to_string(),
                                right_column: rc.to_string(),
                                join_type,
                            });
                        }
                        _ => {
                            diagnostics.push(unsupported(
                                &k_ptr,
                                "relationship key entry requires both left/fromColumn and right/toColumn",
                            ));
                        }
                    }
                }
            } else if let (Some(lc), Some(rc)) = (
                str_field(r_obj, &["fromColumn", "leftColumn"]),
                str_field(r_obj, &["toColumn", "rightColumn"]),
            ) {
                if let Some(rel) = dataset_to_rel.get(from_ds) {
                    let cols = physical_schema.entry(rel.clone()).or_default();
                    if !cols.iter().any(|x| x.eq_ignore_ascii_case(lc)) {
                        cols.push(lc.to_string());
                    }
                }
                if let Some(rel) = dataset_to_rel.get(to_ds) {
                    let cols = physical_schema.entry(rel.clone()).or_default();
                    if !cols.iter().any(|x| x.eq_ignore_ascii_case(rc)) {
                        cols.push(rc.to_string());
                    }
                }
                join_specs.push(JoinSpec {
                    left_column: lc.to_string(),
                    right_column: rc.to_string(),
                    join_type,
                });
            }

            if join_specs.is_empty() {
                diagnostics.push(unsupported(
                    &r_ptr,
                    "relationship requires at least one equi-join key pair",
                ));
                continue;
            }

            links.push(SemanticLink {
                from_logical_table_id: from_lt.clone(),
                to_logical_table_id: to_lt.clone(),
                link_type: str_field(r_obj, &["name", "linkType"]).map(str::to_string),
                cardinality,
                join_specs,
                allocation_weight_column: str_field(r_obj, &["allocationWeightColumn"])
                    .map(str::to_string),
                join_cost: r_obj
                    .get("joinCost")
                    .and_then(Value::as_u64)
                    .map(|v| v as u32),
            });
        }
    }

    if !diagnostics.is_empty() {
        return error_import(diagnostics);
    }

    let snapshot = OntologySnapshot {
        schema_version: ONTOLOGY_SCHEMA_VERSION.to_string(),
        snapshot_id: model_id,
        dialect: dialect.trim().to_ascii_lowercase(),
        default_catalog,
        default_schema,
        logical_tables,
        objects,
        mappings,
        links,
        allowed_functions: Vec::new(),
        extensions: BTreeMap::from([(
            "importedFrom".to_string(),
            json!({ "standard": "apache-ossie", "profile": APACHE_OSSIE_SUPPORTED_PROFILE }),
        )]),
    };

    let (ontology_def, _typed_catalog, mapping_set) =
        from_legacy_v1_snapshot(&snapshot, &physical_schema);
    let digest = canonical_sha256_digest(&snapshot).ok();

    OssieImportResult {
        status: OssieImportStatus::Ok,
        profile_version: APACHE_OSSIE_SUPPORTED_PROFILE.to_string(),
        ontology_definition: Some(ontology_def),
        mapping_set: Some(mapping_set),
        ontology_snapshot: Some(snapshot),
        physical_schema,
        snapshot_digest: digest,
        diagnostics: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn import_metrics_array(
    m_arr: &[Value],
    base_ptr: &str,
    default_dataset: Option<(&str, &str)>,
    dataset_to_lt: &BTreeMap<String, String>,
    dataset_to_rel: &BTreeMap<String, String>,
    physical_schema: &mut PhysicalSchema,
    object_codes: &mut BTreeSet<String>,
    objects: &mut Vec<SemanticObject>,
    mappings: &mut Vec<SemanticMapping>,
    diagnostics: &mut Vec<SemanticDiagnostic>,
) {
    for (m_idx, m_val) in m_arr.iter().enumerate() {
        let m_ptr = format!("{base_ptr}/{m_idx}");
        let Some(m_obj) = m_val.as_object() else {
            diagnostics.push(unsupported(&m_ptr, "metric entry must be an object"));
            continue;
        };
        for bad_k in UNSUPPORTED_METRIC_KEYS {
            if m_obj
                .get(*bad_k)
                .is_some_and(|v| !v.is_null() && v != &Value::Bool(false))
            {
                diagnostics.push(unsupported(
                    format!("{m_ptr}/{bad_k}"),
                    format!("Unsupported Apache Ossie metric modifier `{bad_k}`"),
                ));
            }
        }
        let Some(code) = str_field(m_obj, &["name", "id", "objectCode"]) else {
            diagnostics.push(unsupported(&m_ptr, "metric missing `name`"));
            continue;
        };

        let m_type =
            str_field(m_obj, &["type", "metricKind", "kind"]).map(|s| s.to_ascii_uppercase());
        let formula = str_field(m_obj, &["formula"]);
        let numerator = str_field(m_obj, &["numerator", "numeratorObjectCode"]);
        let denominator = str_field(m_obj, &["denominator", "denominatorObjectCode"]);

        let is_derived = matches!(m_type.as_deref(), Some("DERIVED" | "RATIO" | "FORMULA"))
            || formula.is_some()
            || (numerator.is_some() && denominator.is_some());

        if let Some(t) = m_type.as_deref() {
            if !matches!(
                t,
                "BASE" | "SIMPLE" | "MEASURE" | "DERIVED" | "RATIO" | "FORMULA"
            ) {
                diagnostics.push(unsupported(
                    format!("{m_ptr}/type"),
                    format!("Unsupported Apache Ossie metric type `{t}`"),
                ));
                continue;
            }
        }

        let default_filters = m_obj
            .get("filters")
            .or_else(|| m_obj.get("defaultFilters"))
            .and_then(Value::as_array)
            .map(|arr| parse_filters(arr, &format!("{m_ptr}/filters"), diagnostics))
            .unwrap_or_default();

        let allowed_dimensions = m_obj
            .get("allowedDimensions")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        if is_derived {
            if let Some(f) = formula {
                if let Err(err) = crate::formula::parse_metric_formula(f) {
                    diagnostics.push(unsupported(
                        format!("{m_ptr}/formula"),
                        format!("Unsupported Apache Ossie metric formula `{f}`: {err}"),
                    ));
                    continue;
                }
            }
            if object_codes.insert(code.to_string()) {
                objects.push(SemanticObject {
                    object_code: code.to_string(),
                    object_type: ObjectType::Metric,
                    max_sensitivity: str_field(m_obj, &["maxSensitivity", "sensitivity"])
                        .map(str::to_string),
                    value_type: Some("DOUBLE".to_string()),
                    spec: SemanticObjectSpec {
                        metric_kind: Some(MetricKind::Derived),
                        aggregation: None,
                        numerator_object_code: numerator.map(str::to_string),
                        denominator_object_code: denominator.map(str::to_string),
                        formula: formula.map(str::to_string),
                        default_filters,
                        allowed_dimensions,
                        ..Default::default()
                    },
                });
            }
            continue;
        }

        let agg_raw = str_field(m_obj, &["aggregation", "agg"]).unwrap_or("SUM");
        let agg = match parse_aggregation(agg_raw) {
            Ok(a) => a,
            Err(msg) => {
                diagnostics.push(unsupported(format!("{m_ptr}/aggregation"), msg));
                continue;
            }
        };

        let ds_name = str_field(m_obj, &["dataset", "datasetName", "from"])
            .or_else(|| default_dataset.map(|(n, _)| n));
        let Some(ds_name) = ds_name else {
            diagnostics.push(unsupported(
                &m_ptr,
                format!("Base metric `{code}` requires a `dataset` reference"),
            ));
            continue;
        };
        let Some(lt_id) = default_dataset
            .and_then(|(n, lt)| if n == ds_name { Some(lt) } else { None })
            .or_else(|| dataset_to_lt.get(ds_name).map(String::as_str))
        else {
            diagnostics.push(unsupported(
                format!("{m_ptr}/dataset"),
                format!("Base metric `{code}` references unknown dataset `{ds_name}`"),
            ));
            continue;
        };

        let expr = str_field(m_obj, &["expression", "expressionSql", "expr"]);
        let col = str_field(m_obj, &["column", "physicalColumn", "field"]);
        if expr.is_none() && col.is_none() {
            diagnostics.push(unsupported(
                &m_ptr,
                format!("Base metric `{code}` requires `column` or `expression`"),
            ));
            continue;
        }

        if let (Some(cn), Some(rel)) = (col, dataset_to_rel.get(ds_name)) {
            let cols = physical_schema.entry(rel.clone()).or_default();
            if !cols.iter().any(|x| x.eq_ignore_ascii_case(cn)) {
                cols.push(cn.to_string());
            }
        }

        if object_codes.insert(code.to_string()) {
            objects.push(SemanticObject {
                object_code: code.to_string(),
                object_type: ObjectType::Metric,
                max_sensitivity: str_field(m_obj, &["maxSensitivity", "sensitivity"])
                    .map(str::to_string),
                value_type: Some("NUMERIC".to_string()),
                spec: SemanticObjectSpec {
                    metric_kind: Some(MetricKind::Base),
                    aggregation: Some(agg),
                    default_filters,
                    allowed_dimensions,
                    ..Default::default()
                },
            });
        }
        mappings.push(SemanticMapping {
            object_code: code.to_string(),
            mapping_role: MappingRole::Measure,
            logical_table_id: lt_id.to_string(),
            physical_column: col.map(str::to_string),
            expression_sql: expr.map(str::to_string),
            value_normalization: None,
            priority: 100,
        });
    }
}
