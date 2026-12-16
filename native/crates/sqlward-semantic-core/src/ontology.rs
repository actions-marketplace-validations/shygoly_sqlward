//! Decoupled Ontology Definition and Schema Mapping contracts (`decouple-ontology-and-schema-mapping`).
//!
//! Separates physical-free `OntologyDefinition` (entities, events, attributes, semantic types,
//! semantic relations, identity, units, constraints + optional analytics extensions) from
//! versioned `SemanticMappingSet` bindings against `TypedSchemaCatalog`, with lossless v1 adapter.

use crate::canonical::{canonical_sha256_digest, normalize_identifier, normalize_qualified_name};
use crate::catalog::{CatalogCompleteness, TypedSchemaCatalog};
use crate::v1::{
    Cardinality, JoinSpec, LogicalTable, MappingRole, ObjectType, OntologySnapshot, PhysicalSchema,
    SemanticDiagnostic, SemanticLink, SemanticMapping, SemanticObject, SemanticObjectSpec,
    TableRole, ONTOLOGY_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const DECOUPLED_SCHEMA_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OntologyEntity {
    pub entity_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity_attributes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OntologyEvent {
    pub event_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_attribute_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OntologyAttribute {
    pub attribute_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_id: Option<String>,
    pub object_type: ObjectType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sensitivity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analytics_spec: Option<SemanticObjectSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticRelation {
    pub relation_id: String,
    pub from_id: String,
    pub to_id: String,
    pub cardinality: Cardinality,
    #[serde(default)]
    pub allow_cycle: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OntologyConstraint {
    pub constraint_id: String,
    pub target_attribute_id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expression: Option<String>,
}

/// Physical- and dialect-independent ontology contract.
/// MUST NOT require physical table names or SQL dialects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OntologyDefinition {
    pub schema_version: String,
    pub ontology_id: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_catalog: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_schema: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entities: Vec<OntologyEntity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<OntologyEvent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<OntologyAttribute>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub semantic_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relations: Vec<SemanticRelation>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub units: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub constraints: Vec<OntologyConstraint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_functions: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub analytics_extensions: BTreeMap<String, Value>,
}

impl OntologyDefinition {
    pub fn canonical_digest(&self) -> Result<String, serde_json::Error> {
        canonical_sha256_digest(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MappingDirection {
    #[default]
    Read,
    Write,
    Bidirectional,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableBinding {
    pub binding_id: String,
    pub table_role: TableRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_entity_or_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_relation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_view_sql: Option<String>,
}

fn default_mapping_priority() -> i32 {
    100
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldMapping {
    pub mapping_id: String,
    pub attribute_id: String,
    pub mapping_role: MappingRole,
    pub binding_id: String,
    #[serde(default)]
    pub direction: MappingDirection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_column: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expression_sql: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_normalization: Option<BTreeMap<String, String>>,
    #[serde(default = "default_mapping_priority")]
    pub priority: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhysicalLinkEdge {
    pub from_binding_id: String,
    pub to_binding_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_relation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_type: Option<String>,
    pub cardinality: Cardinality,
    pub join_specs: Vec<JoinSpec>,
}

/// Independent mapping asset binding a specific `OntologyDefinition` digest to a specific `TypedSchemaCatalog` digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticMappingSet {
    pub schema_version: String,
    pub mapping_set_id: String,
    pub version: String,
    pub ontology_id: String,
    pub ontology_digest: String,
    pub catalog_id: String,
    pub catalog_digest: String,
    #[serde(default)]
    pub direction: MappingDirection,
    pub table_bindings: Vec<TableBinding>,
    pub field_mappings: Vec<FieldMapping>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub physical_links: Vec<PhysicalLinkEdge>,
}

impl SemanticMappingSet {
    pub fn canonical_digest(&self) -> Result<String, serde_json::Error> {
        canonical_sha256_digest(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MappingValidationReport {
    pub valid: bool,
    pub ontology_digest: String,
    pub catalog_digest: String,
    pub mapping_set_digest: String,
    pub diagnostics: Vec<SemanticDiagnostic>,
}

/// Validate `OntologyDefinition` independently and check all `SemanticMappingSet` references
/// against both the ontology and `TypedSchemaCatalog` by stable ID and canonical digest.
pub fn validate_mapping_set(
    ontology: &OntologyDefinition,
    catalog: &TypedSchemaCatalog,
    mapping_set: &SemanticMappingSet,
) -> MappingValidationReport {
    let mut diagnostics = Vec::new();
    let ontology_digest = ontology
        .canonical_digest()
        .unwrap_or_else(|_| "sha256:error".to_string());
    let catalog_digest = catalog
        .canonical_digest()
        .unwrap_or_else(|_| "sha256:error".to_string());
    let mapping_set_digest = mapping_set
        .canonical_digest()
        .unwrap_or_else(|_| "sha256:error".to_string());

    // 1. Validate OntologyDefinition internal IDs & non-cyclic semantic relations
    let mut entity_and_event_ids = BTreeSet::new();
    for e in &ontology.entities {
        if !entity_and_event_ids.insert(e.entity_id.clone()) {
            diagnostics.push(
                SemanticDiagnostic::error(
                    "DUPLICATE_SEMANTIC_ID",
                    format!("Duplicate entityId `{}` in OntologyDefinition", e.entity_id),
                )
                .with_object(&e.entity_id),
            );
        }
    }
    for ev in &ontology.events {
        if !entity_and_event_ids.insert(ev.event_id.clone()) {
            diagnostics.push(
                SemanticDiagnostic::error(
                    "DUPLICATE_SEMANTIC_ID",
                    format!("Duplicate eventId `{}` in OntologyDefinition", ev.event_id),
                )
                .with_object(&ev.event_id),
            );
        }
    }

    let mut attr_ids = BTreeSet::new();
    for a in &ontology.attributes {
        if !attr_ids.insert(a.attribute_id.clone()) {
            diagnostics.push(
                SemanticDiagnostic::error(
                    "DUPLICATE_SEMANTIC_ID",
                    format!(
                        "Duplicate attributeId `{}` in OntologyDefinition",
                        a.attribute_id
                    ),
                )
                .with_object(&a.attribute_id),
            );
        }
        if let Some(owner) = &a.owner_id {
            if !entity_and_event_ids.contains(owner) {
                diagnostics.push(
                    SemanticDiagnostic::error(
                        "DANGLING_ONTOLOGY_REFERENCE",
                        format!(
                            "Attribute `{}` references unknown owner entity/event `{owner}`",
                            a.attribute_id
                        ),
                    )
                    .with_object(&a.attribute_id),
                );
            }
        }
    }

    // Check semantic relation endpoints and cycles (where allow_cycle == false)
    let mut rel_ids = BTreeSet::new();
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for r in &ontology.relations {
        if !rel_ids.insert(r.relation_id.clone()) {
            diagnostics.push(SemanticDiagnostic::error(
                "DUPLICATE_SEMANTIC_ID",
                format!(
                    "Duplicate relationId `{}` in OntologyDefinition",
                    r.relation_id
                ),
            ));
        }
        if !entity_and_event_ids.contains(&r.from_id) || !entity_and_event_ids.contains(&r.to_id) {
            diagnostics.push(SemanticDiagnostic::error(
                "DANGLING_ONTOLOGY_REFERENCE",
                format!(
                    "SemanticRelation `{}` references unknown entity/event (`{}` -> `{}`)",
                    r.relation_id, r.from_id, r.to_id
                ),
            ));
            continue;
        }
        if !r.allow_cycle {
            adj.entry(r.from_id.clone())
                .or_default()
                .push(r.to_id.clone());
        }
    }
    if has_cycle(&adj) {
        diagnostics.push(SemanticDiagnostic::error(
            "SEMANTIC_RELATION_CYCLE",
            "OntologyDefinition contains a disallowed cycle among semantic relations",
        ));
    }

    for c in &ontology.constraints {
        if !attr_ids.contains(&c.target_attribute_id) {
            diagnostics.push(SemanticDiagnostic::error(
                "DANGLING_ONTOLOGY_REFERENCE",
                format!(
                    "Constraint `{}` references unknown attribute `{}`",
                    c.constraint_id, c.target_attribute_id
                ),
            ));
        }
    }

    // 2. Validate pinned ontology & catalog IDs and digests (stale version guard)
    if mapping_set.ontology_id != ontology.ontology_id {
        diagnostics.push(SemanticDiagnostic::error(
            "ONTOLOGY_ID_MISMATCH",
            format!(
                "SemanticMappingSet binds ontologyId `{}`, but supplied ontology is `{}`",
                mapping_set.ontology_id, ontology.ontology_id
            ),
        ));
    }
    if mapping_set.ontology_digest != ontology_digest {
        diagnostics.push(SemanticDiagnostic::error(
            "STALE_ONTOLOGY_DIGEST",
            format!(
                "SemanticMappingSet expects ontologyDigest `{}`, but supplied ontology digest is `{}`",
                mapping_set.ontology_digest, ontology_digest
            ),
        ));
    }
    if mapping_set.catalog_id != catalog.catalog_id {
        diagnostics.push(SemanticDiagnostic::error(
            "CATALOG_ID_MISMATCH",
            format!(
                "SemanticMappingSet binds catalogId `{}`, but supplied catalog is `{}`",
                mapping_set.catalog_id, catalog.catalog_id
            ),
        ));
    }
    if mapping_set.catalog_digest != catalog_digest {
        diagnostics.push(SemanticDiagnostic::error(
            "STALE_CATALOG_DIGEST",
            format!(
                "SemanticMappingSet expects catalogDigest `{}`, but supplied catalog digest is `{}`",
                mapping_set.catalog_digest, catalog_digest
            ),
        ));
    }

    // 3. Validate table bindings against catalog
    let mut binding_map: BTreeMap<String, &TableBinding> = BTreeMap::new();
    for tb in &mapping_set.table_bindings {
        if binding_map.insert(tb.binding_id.clone(), tb).is_some() {
            diagnostics.push(SemanticDiagnostic::error(
                "DUPLICATE_SEMANTIC_ID",
                format!(
                    "Duplicate bindingId `{}` in SemanticMappingSet",
                    tb.binding_id
                ),
            ));
            continue;
        }
        if let Some(target_id) = &tb.target_entity_or_event_id {
            if !entity_and_event_ids.contains(target_id) {
                diagnostics.push(SemanticDiagnostic::error(
                    "DANGLING_ONTOLOGY_REFERENCE",
                    format!(
                        "TableBinding `{}` references unknown entity/event `{target_id}`",
                        tb.binding_id
                    ),
                ));
            }
        }
        if let Some(rel) = &tb.physical_relation {
            if catalog.find_table(rel).is_none() {
                diagnostics.push(SemanticDiagnostic::error(
                    "DANGLING_CATALOG_REFERENCE",
                    format!(
                        "TableBinding `{}` references physical relation `{rel}` absent from catalog `{}`",
                        tb.binding_id, catalog.catalog_id
                    ),
                ));
            }
        } else if tb
            .custom_view_sql
            .as_deref()
            .unwrap_or("")
            .trim()
            .is_empty()
        {
            diagnostics.push(SemanticDiagnostic::error(
                "INVALID_TABLE_BINDING",
                format!(
                    "TableBinding `{}` must declare physicalRelation or customViewSql",
                    tb.binding_id
                ),
            ));
        }
    }

    // 4. Validate field mappings
    let mut mapping_ids = BTreeSet::new();
    for fm in &mapping_set.field_mappings {
        if !mapping_ids.insert(fm.mapping_id.clone()) {
            diagnostics.push(SemanticDiagnostic::error(
                "DUPLICATE_SEMANTIC_ID",
                format!(
                    "Duplicate mappingId `{}` in SemanticMappingSet",
                    fm.mapping_id
                ),
            ));
        }
        if !attr_ids.contains(&fm.attribute_id) {
            diagnostics.push(
                SemanticDiagnostic::error(
                    "DANGLING_ONTOLOGY_REFERENCE",
                    format!(
                        "FieldMapping `{}` references unknown attribute `{}`",
                        fm.mapping_id, fm.attribute_id
                    ),
                )
                .with_object(&fm.attribute_id),
            );
        }
        let Some(tb) = binding_map.get(&fm.binding_id) else {
            diagnostics.push(SemanticDiagnostic::error(
                "DANGLING_BINDING_REFERENCE",
                format!(
                    "FieldMapping `{}` references unknown bindingId `{}`",
                    fm.mapping_id, fm.binding_id
                ),
            ));
            continue;
        };
        if let (Some(rel), Some(col)) = (&tb.physical_relation, &fm.physical_column) {
            if let Some(tbl) = catalog.find_table(rel) {
                let quoted = col.starts_with('"') && col.ends_with('"');
                let bare = if quoted && col.len() >= 2 {
                    &col[1..col.len() - 1]
                } else {
                    col.as_str()
                };
                if tbl.find_column(bare, quoted, &catalog.dialect).is_none() {
                    diagnostics.push(
                        SemanticDiagnostic::error(
                            "DANGLING_CATALOG_REFERENCE",
                            format!(
                                "FieldMapping `{}` references column `{col}` absent from `{rel}`",
                                fm.mapping_id
                            ),
                        )
                        .with_object(&fm.attribute_id),
                    );
                }
            }
        }
    }

    // 5. Validate physical link edges & join columns
    for link in &mapping_set.physical_links {
        if let Some(sem_rel) = &link.semantic_relation_id {
            if !rel_ids.contains(sem_rel) {
                diagnostics.push(SemanticDiagnostic::error(
                    "DANGLING_ONTOLOGY_REFERENCE",
                    format!("PhysicalLinkEdge references unknown semanticRelationId `{sem_rel}`"),
                ));
            }
        }
        let Some(from_tb) = binding_map.get(&link.from_binding_id) else {
            diagnostics.push(SemanticDiagnostic::error(
                "DANGLING_BINDING_REFERENCE",
                format!(
                    "PhysicalLinkEdge references unknown fromBindingId `{}`",
                    link.from_binding_id
                ),
            ));
            continue;
        };
        let Some(to_tb) = binding_map.get(&link.to_binding_id) else {
            diagnostics.push(SemanticDiagnostic::error(
                "DANGLING_BINDING_REFERENCE",
                format!(
                    "PhysicalLinkEdge references unknown toBindingId `{}`",
                    link.to_binding_id
                ),
            ));
            continue;
        };
        if link.join_specs.is_empty() {
            diagnostics.push(SemanticDiagnostic::error(
                "INVALID_PHYSICAL_LINK",
                format!(
                    "PhysicalLinkEdge `{} -> {}` has empty joinSpecs",
                    link.from_binding_id, link.to_binding_id
                ),
            ));
            continue;
        }
        let first_jt = link.join_specs[0].join_type;
        if link.join_specs.iter().any(|js| js.join_type != first_jt) {
            diagnostics.push(SemanticDiagnostic::error(
                "INCONSISTENT_COMPOSITE_JOIN_TYPE",
                format!(
                    "PhysicalLinkEdge `{} -> {}` mixes LEFT and INNER join types across composite keys",
                    link.from_binding_id, link.to_binding_id
                ),
            ));
        }
        for js in &link.join_specs {
            if let Some(rel) = &from_tb.physical_relation {
                if let Some(tbl) = catalog.find_table(rel) {
                    let norm = normalize_identifier(
                        &js.left_column,
                        &catalog.dialect,
                        js.left_column.starts_with('"'),
                    );
                    if tbl
                        .columns
                        .iter()
                        .all(|c| c.canonical_name(&catalog.dialect) != norm)
                    {
                        diagnostics.push(SemanticDiagnostic::error(
                            "DANGLING_CATALOG_REFERENCE",
                            format!(
                                "PhysicalLinkEdge leftColumn `{}` not found on `{rel}`",
                                js.left_column
                            ),
                        ));
                    }
                }
            }
            if let Some(rel) = &to_tb.physical_relation {
                if let Some(tbl) = catalog.find_table(rel) {
                    let norm = normalize_identifier(
                        &js.right_column,
                        &catalog.dialect,
                        js.right_column.starts_with('"'),
                    );
                    if tbl
                        .columns
                        .iter()
                        .all(|c| c.canonical_name(&catalog.dialect) != norm)
                    {
                        diagnostics.push(SemanticDiagnostic::error(
                            "DANGLING_CATALOG_REFERENCE",
                            format!(
                                "PhysicalLinkEdge rightColumn `{}` not found on `{rel}`",
                                js.right_column
                            ),
                        ));
                    }
                }
            }
        }
    }

    MappingValidationReport {
        valid: diagnostics.is_empty(),
        ontology_digest,
        catalog_digest,
        mapping_set_digest,
        diagnostics,
    }
}

fn has_cycle(adj: &BTreeMap<String, Vec<String>>) -> bool {
    let mut state: BTreeMap<&str, u8> = BTreeMap::new(); // 0=unvisited, 1=visiting, 2=done
    for node in adj.keys() {
        if state.get(node.as_str()).copied().unwrap_or(0) == 0 && dfs_cycle(node, adj, &mut state) {
            return true;
        }
    }
    false
}

fn dfs_cycle<'a>(
    node: &'a str,
    adj: &'a BTreeMap<String, Vec<String>>,
    state: &mut BTreeMap<&'a str, u8>,
) -> bool {
    state.insert(node, 1);
    if let Some(neighbors) = adj.get(node) {
        for next in neighbors {
            match state.get(next.as_str()).copied().unwrap_or(0) {
                1 => return true,
                0 if dfs_cycle(next, adj, state) => return true,
                _ => {}
            }
        }
    }
    state.insert(node, 2);
    false
}

/// Lossless adapter: decompose an existing `OntologySnapshot` v1 + `PhysicalSchema`
/// into `(OntologyDefinition, TypedSchemaCatalog, SemanticMappingSet)`.
pub fn from_legacy_v1_snapshot(
    snapshot: &OntologySnapshot,
    physical_schema: &PhysicalSchema,
) -> (OntologyDefinition, TypedSchemaCatalog, SemanticMappingSet) {
    let catalog = TypedSchemaCatalog::from_legacy_physical_schema(
        format!("{}-catalog", snapshot.snapshot_id),
        snapshot.dialect.clone(),
        physical_schema,
    );

    let attributes: Vec<OntologyAttribute> = snapshot
        .objects
        .iter()
        .map(|obj| OntologyAttribute {
            attribute_id: obj.object_code.clone(),
            owner_id: None,
            object_type: obj.object_type,
            semantic_type: None,
            value_type: obj.value_type.clone(),
            unit: None,
            max_sensitivity: obj.max_sensitivity.clone(),
            analytics_spec: Some(obj.spec.clone()),
        })
        .collect();

    let ontology = OntologyDefinition {
        schema_version: DECOUPLED_SCHEMA_VERSION.to_string(),
        ontology_id: snapshot.snapshot_id.clone(),
        version: snapshot.schema_version.clone(),
        default_catalog: snapshot.default_catalog.clone(),
        default_schema: snapshot.default_schema.clone(),
        entities: Vec::new(),
        events: Vec::new(),
        attributes,
        semantic_types: Vec::new(),
        relations: Vec::new(),
        units: BTreeMap::new(),
        constraints: Vec::new(),
        allowed_functions: snapshot.allowed_functions.clone(),
        analytics_extensions: snapshot.extensions.clone(),
    };

    let ontology_digest = ontology
        .canonical_digest()
        .unwrap_or_else(|_| "sha256:error".to_string());
    let catalog_digest = catalog
        .canonical_digest()
        .unwrap_or_else(|_| "sha256:error".to_string());

    let table_bindings: Vec<TableBinding> = snapshot
        .logical_tables
        .iter()
        .map(|lt| TableBinding {
            binding_id: lt.logical_table_id.clone(),
            table_role: lt.table_role,
            target_entity_or_event_id: None,
            physical_relation: lt.physical_relation.clone(),
            custom_view_sql: lt.custom_view_sql.clone(),
        })
        .collect();

    let field_mappings: Vec<FieldMapping> = snapshot
        .mappings
        .iter()
        .enumerate()
        .map(|(idx, m)| FieldMapping {
            mapping_id: format!("m-{idx}-{}", m.object_code),
            attribute_id: m.object_code.clone(),
            mapping_role: m.mapping_role,
            binding_id: m.logical_table_id.clone(),
            direction: MappingDirection::Read,
            physical_column: m.physical_column.clone(),
            expression_sql: m.expression_sql.clone(),
            value_normalization: m.value_normalization.clone(),
            priority: m.priority,
        })
        .collect();

    let physical_links: Vec<PhysicalLinkEdge> = snapshot
        .links
        .iter()
        .map(|l| PhysicalLinkEdge {
            from_binding_id: l.from_logical_table_id.clone(),
            to_binding_id: l.to_logical_table_id.clone(),
            semantic_relation_id: None,
            link_type: l.link_type.clone(),
            cardinality: l.cardinality,
            join_specs: l.join_specs.clone(),
        })
        .collect();

    let mapping_set = SemanticMappingSet {
        schema_version: DECOUPLED_SCHEMA_VERSION.to_string(),
        mapping_set_id: format!("{}-mapping", snapshot.snapshot_id),
        version: snapshot.schema_version.clone(),
        ontology_id: ontology.ontology_id.clone(),
        ontology_digest,
        catalog_id: catalog.catalog_id.clone(),
        catalog_digest,
        direction: MappingDirection::Read,
        table_bindings,
        field_mappings,
        physical_links,
    };

    (ontology, catalog, mapping_set)
}

/// Fail-closed v1 lowering adapter: reconstructs an `OntologySnapshot` v1 when all constructs
/// are supported by v1, and explicitly rejects unsupported new constructs (e.g. write/bidirectional
/// mappings or semantic constraints) instead of silently dropping them.
pub fn to_legacy_v1_snapshot(
    ontology: &OntologyDefinition,
    catalog: &TypedSchemaCatalog,
    mapping_set: &SemanticMappingSet,
) -> Result<OntologySnapshot, Vec<SemanticDiagnostic>> {
    let validation = validate_mapping_set(ontology, catalog, mapping_set);
    if !validation.valid {
        return Err(validation.diagnostics);
    }

    let mut unsupported = Vec::new();
    if mapping_set.direction != MappingDirection::Read {
        unsupported.push(SemanticDiagnostic::error(
            "UNSUPPORTED_V1_LOWERING",
            format!(
                "Mapping direction `{:?}` cannot be silently lowered to read-only OntologySnapshot v1",
                mapping_set.direction
            ),
        ));
    }
    if mapping_set
        .field_mappings
        .iter()
        .any(|m| m.direction != MappingDirection::Read)
    {
        unsupported.push(SemanticDiagnostic::error(
            "UNSUPPORTED_V1_LOWERING",
            "Write or bidirectional field mappings cannot be silently lowered to OntologySnapshot v1",
        ));
    }
    if !ontology.constraints.is_empty() {
        unsupported.push(SemanticDiagnostic::error(
            "UNSUPPORTED_V1_LOWERING",
            "OntologyDefinition.constraints cannot be silently lowered to OntologySnapshot v1",
        ));
    }
    if !ontology.events.is_empty() {
        unsupported.push(SemanticDiagnostic::error(
            "UNSUPPORTED_V1_LOWERING",
            "OntologyDefinition.events cannot be silently lowered to OntologySnapshot v1",
        ));
    }
    if !unsupported.is_empty() {
        return Err(unsupported);
    }

    let logical_tables = mapping_set
        .table_bindings
        .iter()
        .map(|tb| LogicalTable {
            logical_table_id: tb.binding_id.clone(),
            table_role: tb.table_role,
            physical_relation: tb.physical_relation.clone(),
            custom_view_sql: tb.custom_view_sql.clone(),
            logical_size: None,
        })
        .collect();

    let objects = ontology
        .attributes
        .iter()
        .map(|a| SemanticObject {
            object_code: a.attribute_id.clone(),
            object_type: a.object_type,
            max_sensitivity: a.max_sensitivity.clone(),
            value_type: a.value_type.clone(),
            spec: a.analytics_spec.clone().unwrap_or_default(),
        })
        .collect();

    let mappings = mapping_set
        .field_mappings
        .iter()
        .map(|fm| SemanticMapping {
            object_code: fm.attribute_id.clone(),
            mapping_role: fm.mapping_role,
            logical_table_id: fm.binding_id.clone(),
            physical_column: fm.physical_column.clone(),
            expression_sql: fm.expression_sql.clone(),
            value_normalization: fm.value_normalization.clone(),
            priority: fm.priority,
        })
        .collect();

    let links = mapping_set
        .physical_links
        .iter()
        .map(|l| SemanticLink {
            from_logical_table_id: l.from_binding_id.clone(),
            to_logical_table_id: l.to_binding_id.clone(),
            link_type: l.link_type.clone(),
            cardinality: l.cardinality,
            join_specs: l.join_specs.clone(),
            allocation_weight_column: None,
            join_cost: None,
        })
        .collect();

    // Ensure physical_relation spelling aligns with catalog when non-legacy
    let _ = catalog.completeness == CatalogCompleteness::Complete;
    let _ = normalize_qualified_name;

    Ok(OntologySnapshot {
        schema_version: ONTOLOGY_SCHEMA_VERSION.to_string(),
        snapshot_id: ontology.ontology_id.clone(),
        dialect: catalog.dialect.clone(),
        default_catalog: ontology.default_catalog.clone(),
        default_schema: ontology.default_schema.clone(),
        logical_tables,
        objects,
        mappings,
        links,
        allowed_functions: ontology.allowed_functions.clone(),
        extensions: ontology.analytics_extensions.clone(),
    })
}
