//! Version 1 public semantic compiler contracts (`OntologySnapshot`, `SemanticQuery`,
//! `CompileSemanticResult`, diagnostics, and policy decision summaries).
//!
//! Re-exported from `sqlward-semantic` so all v1 Rust and WASM callers remain 100% compatible.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const ONTOLOGY_SCHEMA_VERSION: &str = "1.0.0";

/// Physical schema catalog: canonical relation name (e.g. `"ods.orders"`) -> list of column names.
pub type PhysicalSchema = BTreeMap<String, Vec<String>>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OntologySnapshot {
    pub schema_version: String,
    pub snapshot_id: String,
    pub dialect: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_catalog: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_schema: Option<String>,
    pub logical_tables: Vec<LogicalTable>,
    pub objects: Vec<SemanticObject>,
    pub mappings: Vec<SemanticMapping>,
    #[serde(default)]
    pub links: Vec<SemanticLink>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_functions: Vec<String>,
    #[serde(default)]
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TableRole {
    Fact,
    Lookup,
    Dimension,
    Bridge,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogicalTable {
    pub logical_table_id: String,
    pub table_role: TableRole,
    #[serde(default)]
    pub physical_relation: Option<String>,
    #[serde(default)]
    pub custom_view_sql: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_size: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ObjectType {
    Metric,
    Dimension,
    Attribute,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MetricKind {
    Base,
    Derived,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AggregationKind {
    Sum,
    Count,
    CountDistinct,
    Avg,
    Min,
    Max,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Additivity {
    Additive,
    SemiAdditive,
    NonAdditive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WeightingMode {
    #[default]
    Record,
    EqualPerEntity,
    WeightedByColumn,
}

fn default_require_positive_weight() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WeightingSpec {
    #[serde(default)]
    pub mode: WeightingMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_key_object_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer_aggregation: Option<AggregationKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_records_per_unit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight_column: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight_object_code: Option<String>,
    #[serde(default = "default_require_positive_weight")]
    pub require_positive_weight: bool,
}

impl Default for WeightingSpec {
    fn default() -> Self {
        Self {
            mode: WeightingMode::Record,
            unit_key_object_code: None,
            outer_aggregation: None,
            min_records_per_unit: None,
            weight_column: None,
            weight_object_code: None,
            require_positive_weight: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticObjectSpec {
    #[serde(default)]
    pub metric_kind: Option<MetricKind>,
    #[serde(default)]
    pub aggregation: Option<AggregationKind>,
    #[serde(default)]
    pub numerator_object_code: Option<String>,
    #[serde(default)]
    pub denominator_object_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formula: Option<String>,
    #[serde(default)]
    pub default_filters: Vec<FilterRequest>,
    #[serde(default)]
    pub allowed_dimensions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additivity: Option<Additivity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub non_additive_dimensions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weighting: Option<WeightingSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticObject {
    pub object_code: String,
    pub object_type: ObjectType,
    #[serde(default)]
    pub max_sensitivity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_type: Option<String>,
    #[serde(default)]
    pub spec: SemanticObjectSpec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MappingRole {
    Measure,
    Key,
    Desc,
    Time,
    Filter,
}

fn default_priority() -> i32 {
    100
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticMapping {
    pub object_code: String,
    pub mapping_role: MappingRole,
    pub logical_table_id: String,
    #[serde(default)]
    pub physical_column: Option<String>,
    #[serde(default)]
    pub expression_sql: Option<String>,
    #[serde(default)]
    pub value_normalization: Option<BTreeMap<String, String>>,
    #[serde(default = "default_priority")]
    pub priority: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Cardinality {
    #[serde(rename = "1:1")]
    OneToOne,
    #[serde(rename = "N:1")]
    ManyToOne,
    #[serde(rename = "1:N")]
    OneToMany,
    #[serde(rename = "N:M")]
    ManyToMany,
}

impl Cardinality {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OneToOne => "1:1",
            Self::ManyToOne => "N:1",
            Self::OneToMany => "1:N",
            Self::ManyToMany => "N:M",
        }
    }

    pub fn inverse(self) -> Self {
        match self {
            Self::OneToOne => Self::OneToOne,
            Self::ManyToOne => Self::OneToMany,
            Self::OneToMany => Self::ManyToOne,
            Self::ManyToMany => Self::ManyToMany,
        }
    }

    pub fn is_safe_star_join(self) -> bool {
        matches!(self, Self::OneToOne | Self::ManyToOne)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum JoinType {
    #[default]
    Left,
    Inner,
}

impl JoinType {
    pub fn as_sql(self) -> &'static str {
        match self {
            Self::Left => "LEFT JOIN",
            Self::Inner => "INNER JOIN",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinSpec {
    pub left_column: String,
    pub right_column: String,
    #[serde(default)]
    pub join_type: JoinType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticLink {
    pub from_logical_table_id: String,
    pub to_logical_table_id: String,
    #[serde(default)]
    pub link_type: Option<String>,
    pub cardinality: Cardinality,
    pub join_specs: Vec<JoinSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocation_weight_column: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_cost: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TimeGrain {
    Day,
    Week,
    Month,
    Quarter,
    Year,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DimensionRequest {
    pub object_code: String,
    #[serde(default)]
    pub time_grain: Option<TimeGrain>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_alias: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FilterOp {
    Eq,
    Neq,
    Gt,
    Gte,
    Lt,
    Lte,
    In,
    NotIn,
    Like,
    IsNull,
    IsNotNull,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilterRequest {
    pub object_code: String,
    pub op: FilterOp,
    #[serde(default)]
    pub values: Vec<Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SortDirection {
    #[default]
    Asc,
    Desc,
}

impl SortDirection {
    pub fn as_sql(self) -> &'static str {
        match self {
            Self::Asc => "ASC",
            Self::Desc => "DESC",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrderByRequest {
    pub object_code: String,
    #[serde(default)]
    pub direction: SortDirection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PlannerMode {
    #[default]
    StarJoin,
    MultiFactCte,
}

/// Compilation strictness mode.
///
/// - `QueryLegacy` (default): preserves existing read-only query compatibility while still
///   explicitly distinguishing `NOT_EVALUATED_LEGACY_READ_ONLY` when no policy snapshot was supplied.
/// - `StrictReadOnly`: fails closed on any binder error, unresolved column/relation, incomplete
///   lineage, or stale policy digest.
/// - `StrictExecutableWrite`: requires explicit policy snapshot, verified policy digest match
///   (if provided), and non-empty caller principal authorization evidence; never emits executable
///   artifacts when policy is absent or stale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CompileMode {
    #[default]
    QueryLegacy,
    StrictReadOnly,
    StrictExecutableWrite,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CompileOptions {
    #[serde(default)]
    pub compile_mode: CompileMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_policy_digest: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ParameterMode {
    #[default]
    Inline,
    Positional,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SqlParam {
    pub index: usize,
    pub placeholder: String,
    pub value: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InputRequiredHint {
    pub field: String,
    pub reason_code: String,
    pub message: String,
    #[serde(default)]
    pub allowed_candidates: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SemanticQuery {
    #[serde(default)]
    pub query_id: Option<String>,
    #[serde(default)]
    pub metrics: Vec<String>,
    #[serde(default)]
    pub dimensions: Vec<DimensionRequest>,
    #[serde(default)]
    pub filters: Vec<FilterRequest>,
    #[serde(default)]
    pub order_by: Vec<OrderByRequest>,
    #[serde(default)]
    pub limit: Option<u64>,
    #[serde(default)]
    pub planner_mode: Option<PlannerMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_mode: Option<ParameterMode>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CompileStatus {
    Ok,
    Denied,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PlanSummary {
    pub strategy: String,
    pub ctes: Vec<String>,
    pub tables_used: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LineageSummary {
    pub physical_columns: Vec<String>,
    pub max_sensitivity: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyViolation {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_column: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_rule: Option<String>,
}

/// Explicit policy evaluation status so callers can distinguish policy-authorized ALLOW
/// from legacy policy-free read-only compatibility mode or missing/stale authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyEvaluationStatus {
    EvaluatedAllow,
    EvaluatedDeny,
    NotEvaluatedLegacyReadOnly,
    MissingPolicy,
    StalePolicyDigest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDecisionSummary {
    pub allowed: bool,
    pub violations: Vec<PolicyViolation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluation_status: Option<PolicyEvaluationStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
}

impl Default for PolicyDecisionSummary {
    fn default() -> Self {
        Self {
            allowed: true,
            violations: Vec::new(),
            evaluation_status: None,
            policy_digest: None,
            catalog_digest: None,
            principal_id: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticDiagnostic {
    pub code: String,
    pub severity: DiagnosticSeverity,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_code: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggestions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl SemanticDiagnostic {
    pub fn error(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            severity: DiagnosticSeverity::Error,
            message: message.into(),
            object_code: None,
            suggestions: Vec::new(),
            details: None,
        }
    }

    pub fn warning(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            severity: DiagnosticSeverity::Warning,
            message: message.into(),
            object_code: None,
            suggestions: Vec::new(),
            details: None,
        }
    }

    pub fn with_object(mut self, object_code: impl Into<String>) -> Self {
        self.object_code = Some(object_code.into());
        self
    }

    pub fn with_suggestions(mut self, suggestions: Vec<String>) -> Self {
        self.suggestions = suggestions;
        self
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompileSemanticResult {
    pub status: CompileStatus,
    pub dialect: String,
    pub sql: Option<String>,
    pub plan_summary: PlanSummary,
    pub lineage: LineageSummary,
    pub policy_decision: PolicyDecisionSummary,
    pub diagnostics: Vec<SemanticDiagnostic>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<SqlParam>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_required: Option<InputRequiredHint>,
}
