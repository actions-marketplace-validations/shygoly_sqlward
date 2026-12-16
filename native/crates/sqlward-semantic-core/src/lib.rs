//! `sqlward-semantic-core`: Shared database-free, wasm32-compatible semantic compiler core.
//!
//! Owns reusable semantic contracts, canonical digests, typed schema catalog,
//! decoupled ontology & mapping validators, and typed relational plan IR.
//! Intentionally has ZERO dependency on query planning (`sqlward-semantic`),
//! policy orchestration (`sqlward-policy`), or execution adapters (`sqlward-adapters`).

pub mod canonical;
pub mod catalog;
pub mod formula;
pub mod interop;
pub mod ontology;
pub mod relational_ir;
pub mod v1;

pub use canonical::{
    canonical_json, canonical_sha256_digest, normalize_identifier, normalize_qualified_name,
    sha256_hex,
};
pub use catalog::{
    check_target_assignment, check_type_compatibility, parse_dialect_type, validate_typed_catalog,
    CanonicalDataType, CatalogColumn, CatalogCompleteness, CatalogProvenance, CatalogTable,
    ForeignKeySpec, TargetAssignmentReport, TypeCompatibility, TypedCatalogValidationReport,
    TypedSchemaCatalog, TYPED_CATALOG_SCHEMA_VERSION,
};
pub use formula::{parse_metric_formula, FormulaBinOp, FormulaExpr, MAX_FORMULA_DEPTH};
pub use interop::{
    import_apache_ossie, OssieImportResult, OssieImportStatus, APACHE_OSSIE_SUPPORTED_PROFILE,
};
pub use ontology::{
    from_legacy_v1_snapshot, to_legacy_v1_snapshot, validate_mapping_set, FieldMapping,
    MappingDirection, MappingValidationReport, OntologyAttribute, OntologyConstraint,
    OntologyDefinition, OntologyEntity, OntologyEvent, PhysicalLinkEdge, SemanticMappingSet,
    SemanticRelation, TableBinding, DECOUPLED_SCHEMA_VERSION,
};
pub use relational_ir::{
    lower_relational_plan, validate_relational_plan, CaseBranch, JoinKeyPair, LoweredSqlResult,
    PlanColumn, PlanNode, PlanOp, PlanValidationReport, PredicateOp, ProjectItem, RelationalPlanIr,
    RelationalSqlEmitter, SortKey, StandardRelationalEmitter, TypedExpr,
    RELATIONAL_PLAN_IR_VERSION,
};
pub use v1::*;
