//! Pure-Rust OMOP CDM 5.4 semantic lineage, profile, and mapping impact analysis:
//! - `semantic-lineage-extension/v1`
//! - `omop-lineage-profile/v1`
//! - `mapping-impact-analysis/v1`

use crate::canonical_sha256;
use serde::{Deserialize, Serialize};
use sqlward_adapter_polyglot::{analyze_sql_with_options, AnalyzeOptions, CatalogMap};
use sqlward_binding::normalize_dialect;
use sqlward_ir::ColumnEdge;
use sqlward_lineage::impact_downstream;
use std::collections::{BTreeMap, BTreeSet};

pub const SEMANTIC_CONTRACT_VERSION: &str = "semantic-lineage-extension/v1";
pub const OMOP_PROFILE_CONTRACT_VERSION: &str = "omop-lineage-profile/v1";
pub const MAPPING_IMPACT_CONTRACT_VERSION: &str = "mapping-impact-analysis/v1";

const OMOP_CDM54_CLINICAL_TABLES: &[&str] = &[
    "person",
    "observation_period",
    "visit_occurrence",
    "visit_detail",
    "condition_occurrence",
    "drug_exposure",
    "procedure_occurrence",
    "device_exposure",
    "measurement",
    "observation",
    "death",
    "note",
    "specimen",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MappingRuleSpec {
    pub rule_id: String,
    pub source_table: String,
    pub source_column: String,
    pub target_table: String,
    pub target_column: String,
    pub concept_domain: String,
    #[serde(default)]
    pub transform_expr: Option<String>,
    #[serde(default)]
    pub sensitivity_tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MappingRelease {
    pub release_id: String,
    pub version: String,
    pub cdm_version: String,
    pub rules: Vec<MappingRuleSpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OmopProfileRequest {
    pub dialect: String,
    pub sql: String,
    pub release: MappingRelease,
    #[serde(default)]
    pub catalog_schema: Option<CatalogMap>,
    #[serde(default)]
    pub execution_observation: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OmopProfileReport {
    pub contract_version: String,
    pub semantic_contract_version: String,
    pub cdm_version: String,
    pub release_id: String,
    pub release_version: String,
    pub omop_tables_touched: Vec<String>,
    pub edges: Vec<ColumnEdge>,
    pub semantic_tags_by_target: BTreeMap<String, Vec<String>>,
    /// Execution observation is strictly separated from static lineage edges.
    pub execution_observation_separated: bool,
    pub digest: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MappingImpactRequest {
    pub base_release: MappingRelease,
    pub head_release: MappingRelease,
    #[serde(default)]
    pub downstream_edges: Vec<ColumnEdge>,
    #[serde(default)]
    pub protected_tables: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MappingImpactReport {
    pub contract_version: String,
    pub decision: String,
    pub added_rules: Vec<String>,
    pub removed_rules: Vec<String>,
    pub modified_rules: Vec<String>,
    pub impacted_fields: Vec<String>,
    pub protected_hits: Vec<String>,
    pub digest: String,
}

pub fn profile_omop_lineage(req: &OmopProfileRequest) -> Result<OmopProfileReport, String> {
    if req.release.cdm_version != "5.4" {
        return Err(format!(
            "unsupported OMOP CDM version '{}'; expected '5.4'",
            req.release.cdm_version
        ));
    }
    let norm_dialect = normalize_dialect(&req.dialect).ok_or("unsupported dialect")?;
    let opts = AnalyzeOptions {
        catalog: req.catalog_schema.as_ref(),
        default_schema: None,
        case_sensitive_relations: None,
    };
    let analyzed = analyze_sql_with_options(&req.sql, norm_dialect, opts)
        .map_err(|e| format!("sql analysis error: {e}"))?;

    let mut omop_tables = BTreeSet::new();
    for edge in &analyzed.edges {
        for tbl in [&edge.source_table, &edge.target_table] {
            let short = tbl.rsplit('.').next().unwrap_or(tbl).to_ascii_lowercase();
            if OMOP_CDM54_CLINICAL_TABLES.contains(&short.as_str()) {
                omop_tables.insert(tbl.clone());
            }
        }
    }

    let mut semantic_tags_by_target: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for rule in &req.release.rules {
        let key = format!("{}.{}", rule.target_table, rule.target_column);
        let mut tags = rule.sensitivity_tags.clone();
        tags.push(format!("omop:domain:{}", rule.concept_domain));
        tags.push(format!("omop:rule:{}", rule.rule_id));
        tags.sort();
        tags.dedup();
        semantic_tags_by_target.insert(key, tags);
    }

    let touched: Vec<String> = omop_tables.into_iter().collect();
    let digest = canonical_sha256(&(
        &req.release.release_id,
        &req.release.version,
        &touched,
        &analyzed.edges,
        &semantic_tags_by_target,
    ))?;

    Ok(OmopProfileReport {
        contract_version: OMOP_PROFILE_CONTRACT_VERSION.into(),
        semantic_contract_version: SEMANTIC_CONTRACT_VERSION.into(),
        cdm_version: req.release.cdm_version.clone(),
        release_id: req.release.release_id.clone(),
        release_version: req.release.version.clone(),
        omop_tables_touched: touched,
        edges: analyzed.edges,
        semantic_tags_by_target,
        execution_observation_separated: true,
        digest,
    })
}

pub fn analyze_mapping_impact(req: &MappingImpactRequest) -> Result<MappingImpactReport, String> {
    if req.base_release.cdm_version != "5.4" {
        return Err(format!(
            "unsupported base OMOP CDM version '{}'; expected '5.4'",
            req.base_release.cdm_version
        ));
    }
    if req.head_release.cdm_version != "5.4" {
        return Err(format!(
            "unsupported head OMOP CDM version '{}'; expected '5.4'",
            req.head_release.cdm_version
        ));
    }
    let base_map: BTreeMap<&str, &MappingRuleSpec> = req
        .base_release
        .rules
        .iter()
        .map(|r| (r.rule_id.as_str(), r))
        .collect();
    let head_map: BTreeMap<&str, &MappingRuleSpec> = req
        .head_release
        .rules
        .iter()
        .map(|r| (r.rule_id.as_str(), r))
        .collect();

    let mut added_rules = Vec::new();
    let mut removed_rules = Vec::new();
    let mut modified_rules = Vec::new();
    let mut changed_origins: BTreeSet<(String, String)> = BTreeSet::new();

    for (id, head_r) in &head_map {
        match base_map.get(id) {
            None => {
                added_rules.push((*id).to_string());
                changed_origins.insert((head_r.target_table.clone(), head_r.target_column.clone()));
            }
            Some(base_r) if *base_r != *head_r => {
                modified_rules.push((*id).to_string());
                changed_origins.insert((head_r.target_table.clone(), head_r.target_column.clone()));
            }
            _ => {}
        }
    }
    for (id, base_r) in &base_map {
        if !head_map.contains_key(id) {
            removed_rules.push((*id).to_string());
            changed_origins.insert((base_r.target_table.clone(), base_r.target_column.clone()));
        }
    }

    let mut impacted_fields = BTreeSet::new();
    for (tbl, col) in &changed_origins {
        impacted_fields.insert(format!("{tbl}.{col}"));
        let down = impact_downstream(&req.downstream_edges, tbl, col);
        for h in down.hits {
            impacted_fields.insert(format!("{}.{}", h.table, h.column));
        }
    }

    let protected_set: BTreeSet<String> = req
        .protected_tables
        .iter()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    let protected_hits: Vec<String> = impacted_fields
        .iter()
        .filter(|field| {
            let tbl = field.rsplit_once('.').map(|(t, _)| t).unwrap_or(field);
            protected_set.contains(&tbl.to_ascii_lowercase())
        })
        .cloned()
        .collect();

    let decision = if !protected_hits.is_empty() {
        "BLOCK"
    } else {
        "PASS"
    };
    let impacted_vec: Vec<String> = impacted_fields.into_iter().collect();
    let digest = canonical_sha256(&(
        decision,
        &added_rules,
        &removed_rules,
        &modified_rules,
        &impacted_vec,
        &protected_hits,
    ))?;

    Ok(MappingImpactReport {
        contract_version: MAPPING_IMPACT_CONTRACT_VERSION.into(),
        decision: decision.into(),
        added_rules,
        removed_rules,
        modified_rules,
        impacted_fields: impacted_vec,
        protected_hits,
        digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlward_ir::DependencyType;

    #[test]
    fn omop_profile_and_mapping_impact_block_protected_clinical_change() {
        let base_rel = MappingRelease {
            release_id: "omop-rel".into(),
            version: "1.0.0".into(),
            cdm_version: "5.4".into(),
            rules: vec![MappingRuleSpec {
                rule_id: "r_person_dob".into(),
                source_table: "ehr.patient".into(),
                source_column: "birth_year".into(),
                target_table: "cdm.person".into(),
                target_column: "year_of_birth".into(),
                concept_domain: "Person".into(),
                transform_expr: Some("CAST(birth_year AS INT)".into()),
                sensitivity_tags: vec!["PHI".into()],
            }],
        };
        let prof = profile_omop_lineage(&OmopProfileRequest {
            dialect: "postgres".into(),
            sql: "INSERT INTO cdm.person (person_id, year_of_birth) SELECT id, birth_year FROM ehr.patient".into(),
            release: base_rel.clone(),
            catalog_schema: None,
            execution_observation: None,
        })
        .unwrap();
        assert!(prof
            .omop_tables_touched
            .iter()
            .any(|t| t.contains("person")));
        assert!(prof.execution_observation_separated);

        let mut head_rel = base_rel.clone();
        head_rel.version = "2.0.0".into();
        head_rel.rules[0].transform_expr = Some("COALESCE(birth_year, 1900)".into());
        let imp = analyze_mapping_impact(&MappingImpactRequest {
            base_release: base_rel,
            head_release: head_rel,
            downstream_edges: vec![ColumnEdge {
                source_table: "cdm.person".into(),
                source_column: "year_of_birth".into(),
                target_table: "mart.cohort_summary".into(),
                target_column: "birth_year".into(),
                dependency_type: DependencyType::Direct,
                relation: "COPY".into(),
                transform_expr: None,
                masking_applied: false,
                source_table_as_written: None,
                target_table_as_written: None,
            }],
            protected_tables: vec!["mart.cohort_summary".into()],
        })
        .unwrap();
        assert_eq!(imp.decision, "BLOCK");
        assert_eq!(imp.modified_rules, vec!["r_person_dob"]);
        assert!(imp
            .protected_hits
            .contains(&"mart.cohort_summary.birth_year".to_string()));
    }
}
