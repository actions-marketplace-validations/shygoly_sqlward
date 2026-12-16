//! Deterministic, byte-budgeted semantic ontology context slicing (`retrieve_semantic_context`).
//!
//! Designed for LLM agents and MCP `sqlward_semantic_context`:
//! - Scores semantic metrics, compatible dimensions, and filterable attributes deterministically
//!   using lexical token match + explicit `focusObjects` + safe `join_graph` reachability.
//! - Respects `allowedDimensions` and omits raw physical `expressionSql` by default so agents
//!   are never tempted to write raw SQL.
//! - Guarantees serialized JSON output stays strictly within `maxBytes` (default `16_384`).

use crate::compiler::{primary_mapping, PreparedSemanticSnapshot};
use crate::planner::is_strict_n_to_one_reachable;
use crate::types::{AggregationKind, MappingRole, MetricKind, ObjectType};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const DEFAULT_SEMANTIC_CONTEXT_MAX_BYTES: usize = 16_384;
pub const MIN_SEMANTIC_CONTEXT_MAX_BYTES: usize = 256;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticContextRequest {
    #[serde(default)]
    pub query_hint: Option<String>,
    #[serde(default)]
    pub focus_objects: Vec<String>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub include_expressions: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticContextMetric {
    pub object_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric_kind: Option<MetricKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregation: Option<AggregationKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formula: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitivity_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compatible_dimensions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expression_sql: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticContextDimension {
    pub object_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub time_grains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitivity_tier: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticContextAttribute {
    pub object_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitivity_tier: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticContextSlice {
    pub snapshot_id: String,
    pub dialect: String,
    pub max_bytes: usize,
    pub used_bytes: usize,
    pub truncated: bool,
    pub metrics: Vec<SemanticContextMetric>,
    pub compatible_dimensions: Vec<SemanticContextDimension>,
    pub filterable_attributes: Vec<SemanticContextAttribute>,
}

fn tokenize_hint(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| s.len() >= 2)
        .collect()
}

fn lexical_score(code: &str, hint_tokens: &BTreeSet<String>, focus: &BTreeSet<String>) -> u32 {
    let mut score = 0u32;
    if focus.contains(code) {
        score += 1000;
    }
    let code_tokens = tokenize_hint(code);
    for ht in hint_tokens {
        if code.eq_ignore_ascii_case(ht) {
            score += 200;
        } else if code_tokens.contains(ht) {
            score += 60;
        } else if code.to_ascii_lowercase().contains(ht) {
            score += 25;
        }
    }
    score
}

fn is_dimension_reachable_for_metric(
    snapshot: &PreparedSemanticSnapshot,
    metric_code: &str,
    dim_code: &str,
) -> bool {
    let Some(metric_obj) = snapshot.objects.get(metric_code) else {
        return false;
    };
    if !metric_obj.spec.allowed_dimensions.is_empty()
        && !metric_obj
            .spec
            .allowed_dimensions
            .iter()
            .any(|d| d == dim_code)
    {
        return false;
    }
    let Some(dim_map) = primary_mapping(snapshot, dim_code) else {
        return false;
    };
    if let Some(m_map) = primary_mapping(snapshot, metric_code) {
        return is_strict_n_to_one_reachable(
            snapshot,
            &m_map.logical_table_id,
            &dim_map.logical_table_id,
        );
    }
    // Derived metric: check safe reachability from any referenced base metric
    let deps = snapshot.derived_metric_deps(metric_code);
    if deps.is_empty() {
        return false;
    }
    deps.iter()
        .all(|dep| is_dimension_reachable_for_metric(snapshot, dep, dim_code))
}

pub fn retrieve_semantic_context(
    snapshot: &PreparedSemanticSnapshot,
    req: &SemanticContextRequest,
) -> SemanticContextSlice {
    let max_bytes = req
        .max_bytes
        .unwrap_or(DEFAULT_SEMANTIC_CONTEXT_MAX_BYTES)
        .max(MIN_SEMANTIC_CONTEXT_MAX_BYTES);
    let hint_tokens = req
        .query_hint
        .as_deref()
        .map(tokenize_hint)
        .unwrap_or_default();
    let focus: BTreeSet<String> = req.focus_objects.iter().cloned().collect();

    let all_dim_codes: Vec<String> = snapshot
        .objects
        .values()
        .filter(|o| o.object_type == ObjectType::Dimension)
        .map(|o| o.object_code.clone())
        .collect();

    // Score and sort metrics deterministically: (score DESC, object_code ASC)
    let mut scored_metrics: Vec<(u32, SemanticContextMetric)> = snapshot
        .objects
        .values()
        .filter(|o| o.object_type == ObjectType::Metric)
        .map(|o| {
            let score = lexical_score(&o.object_code, &hint_tokens, &focus);
            let compat_dims: Vec<String> = all_dim_codes
                .iter()
                .filter(|d| is_dimension_reachable_for_metric(snapshot, &o.object_code, d))
                .cloned()
                .collect();
            let expression_sql = if req.include_expressions {
                primary_mapping(snapshot, &o.object_code).and_then(|m| m.expression_sql.clone())
            } else {
                None
            };
            (
                score,
                SemanticContextMetric {
                    object_code: o.object_code.clone(),
                    metric_kind: o.spec.metric_kind,
                    aggregation: o.spec.aggregation,
                    formula: o.spec.formula.clone(),
                    value_type: o.value_type.clone(),
                    sensitivity_tier: o.max_sensitivity.clone(),
                    compatible_dimensions: compat_dims,
                    expression_sql,
                },
            )
        })
        .collect();
    scored_metrics.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.object_code.cmp(&b.1.object_code))
    });

    let mut slice = SemanticContextSlice {
        snapshot_id: snapshot.snapshot_id.clone(),
        dialect: snapshot.dialect.clone(),
        max_bytes,
        used_bytes: 0,
        truncated: false,
        metrics: Vec::new(),
        compatible_dimensions: Vec::new(),
        filterable_attributes: Vec::new(),
    };

    let measure_bytes = |s: &SemanticContextSlice| -> usize {
        serde_json::to_vec(s).map(|v| v.len()).unwrap_or(usize::MAX)
    };

    // Greedily admit highest-scored metrics within budget
    let mut selected_compat_dims: BTreeSet<String> = BTreeSet::new();
    for (_score, m) in scored_metrics {
        let mut cand = slice.clone();
        cand.metrics.push(m.clone());
        cand.used_bytes = 999_999; // reserve digits for usedBytes
        if measure_bytes(&cand) <= max_bytes {
            for d in &m.compatible_dimensions {
                selected_compat_dims.insert(d.clone());
            }
            slice.metrics.push(m);
        } else {
            slice.truncated = true;
        }
    }

    // Score and admit compatible dimensions (prioritizing dimensions reachable from selected metrics)
    let mut scored_dims: Vec<(u32, SemanticContextDimension)> = snapshot
        .objects
        .values()
        .filter(|o| o.object_type == ObjectType::Dimension)
        .filter(|o| {
            selected_compat_dims.is_empty()
                || selected_compat_dims.contains(&o.object_code)
                || focus.contains(&o.object_code)
        })
        .map(|o| {
            let mut score = lexical_score(&o.object_code, &hint_tokens, &focus);
            if selected_compat_dims.contains(&o.object_code) {
                score += 100;
            }
            let is_time = primary_mapping(snapshot, &o.object_code)
                .map(|m| m.mapping_role == MappingRole::Time)
                .unwrap_or(false)
                || matches!(
                    o.value_type
                        .as_deref()
                        .map(str::to_ascii_uppercase)
                        .as_deref(),
                    Some("DATE" | "TIMESTAMP" | "TIMESTAMPTZ")
                );
            let time_grains = if is_time {
                vec![
                    "DAY".into(),
                    "WEEK".into(),
                    "MONTH".into(),
                    "QUARTER".into(),
                    "YEAR".into(),
                ]
            } else {
                Vec::new()
            };
            (
                score,
                SemanticContextDimension {
                    object_code: o.object_code.clone(),
                    value_type: o.value_type.clone(),
                    time_grains,
                    sensitivity_tier: o.max_sensitivity.clone(),
                },
            )
        })
        .collect();
    scored_dims.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.object_code.cmp(&b.1.object_code))
    });

    for (_score, d) in scored_dims {
        let mut cand = slice.clone();
        cand.compatible_dimensions.push(d.clone());
        cand.used_bytes = 999_999;
        if measure_bytes(&cand) <= max_bytes {
            slice.compatible_dimensions.push(d);
        } else {
            slice.truncated = true;
        }
    }

    // Score and admit filterable attributes
    let mut scored_attrs: Vec<(u32, SemanticContextAttribute)> = snapshot
        .objects
        .values()
        .filter(|o| o.object_type == ObjectType::Attribute)
        .map(|o| {
            let score = lexical_score(&o.object_code, &hint_tokens, &focus);
            (
                score,
                SemanticContextAttribute {
                    object_code: o.object_code.clone(),
                    value_type: o.value_type.clone(),
                    sensitivity_tier: o.max_sensitivity.clone(),
                },
            )
        })
        .collect();
    scored_attrs.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.object_code.cmp(&b.1.object_code))
    });

    for (_score, a) in scored_attrs {
        let mut cand = slice.clone();
        cand.filterable_attributes.push(a.clone());
        cand.used_bytes = 999_999;
        if measure_bytes(&cand) <= max_bytes {
            slice.filterable_attributes.push(a);
        } else {
            slice.truncated = true;
        }
    }

    slice.used_bytes = measure_bytes(&slice);
    // Final exact convergence for used_bytes digit count
    let exact = measure_bytes(&slice);
    slice.used_bytes = exact;
    slice
}
