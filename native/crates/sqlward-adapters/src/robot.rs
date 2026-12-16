//! `robot-artifact-lineage/v1`: read-only bounded RobotDataOps artifact lineage & impact.

use crate::canonical_sha256;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const ROBOT_LINEAGE_CONTRACT_VERSION: &str = "robot-artifact-lineage/v1";
pub const PROVENANCE_NON_CAUSAL_NOTE: &str =
    "Static artifact provenance graph only; does not assert physical/causal robot runtime behavior.";

const FUTURE_SKEW_SECONDS: u64 = 60;

const CANONICAL_KINDS: &[&str] = &[
    "Episode",
    "Stream",
    "DerivedArtifact",
    "TransformedArtifact",
    "QC",
    "QCAssessment",
    "Dataset",
    "DatasetRelease",
    "ModelArtifact",
    "Checkpoint",
    "Evaluation",
    "EvaluationRun",
    "Change",
    "CalibrationVersion",
    "SceneAsset",
    "PolicyAsset",
    "SqlLineageRef",
];

const CANONICAL_RELATIONS: &[&str] = &[
    "GENERATED_BY",
    "OBSERVED_IN",
    "DERIVED_FROM",
    "QC_ASSESSED_BY",
    "INCLUDED_IN",
    "FILTERED_BY",
    "TRAINED_ON",
    "EVALUATED_ON",
    "EVALUATED_BY",
    "PRODUCED_BY",
    "MOTIVATED",
    "USES_CALIBRATION",
    "USES_MODEL",
    "USES_SCENE",
    "USES_POLICY",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RobotArtifactNode {
    pub artifact_id: String,
    pub kind: String,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RobotArtifactEdge {
    pub source_id: String,
    pub target_id: String,
    pub relation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RobotGraphSnapshot {
    pub contract_version: String,
    pub snapshot_id: String,
    pub captured_at_epoch_sec: u64,
    #[serde(default = "default_max_age")]
    pub max_age_seconds: u64,
    pub nodes: Vec<RobotArtifactNode>,
    pub edges: Vec<RobotArtifactEdge>,
    #[serde(default)]
    pub digest: Option<String>,
}

fn default_max_age() -> u64 {
    86_400
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RobotImpactQuery {
    pub snapshot: RobotGraphSnapshot,
    pub artifact_id: String,
    #[serde(default = "default_direction")]
    pub direction: String,
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
    #[serde(default)]
    pub now_epoch_sec: Option<u64>,
}

fn default_direction() -> String {
    "downstream".into()
}

fn default_max_depth() -> usize {
    32
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RobotImpactResult {
    pub contract_version: String,
    pub status: String,
    pub snapshot_id: String,
    pub origin_artifact_id: String,
    pub direction: String,
    pub freshness: String,
    pub impacted_artifacts: Vec<String>,
    pub depth_by_artifact: BTreeMap<String, usize>,
    pub diagnostics: Vec<String>,
    pub provenance_note: String,
}

pub fn compute_robot_snapshot_digest(snap: &RobotGraphSnapshot) -> Result<String, String> {
    let mut nodes = snap.nodes.clone();
    nodes.sort_by(|a, b| a.artifact_id.cmp(&b.artifact_id));
    let mut edges = snap.edges.clone();
    edges.sort_by(|a, b| {
        (&a.source_id, &a.target_id, &a.relation).cmp(&(&b.source_id, &b.target_id, &b.relation))
    });
    canonical_sha256(&(
        &snap.contract_version,
        &snap.snapshot_id,
        snap.captured_at_epoch_sec,
        snap.max_age_seconds,
        &nodes,
        &edges,
    ))
}

pub fn seal_robot_snapshot(mut snap: RobotGraphSnapshot) -> Result<RobotGraphSnapshot, String> {
    snap.contract_version = ROBOT_LINEAGE_CONTRACT_VERSION.into();
    snap.digest = Some(compute_robot_snapshot_digest(&snap)?);
    Ok(snap)
}

pub fn query_robot_impact(query: &RobotImpactQuery) -> Result<RobotImpactResult, String> {
    let snap = &query.snapshot;
    let mut diagnostics = Vec::new();
    let mut fail_closed = false;

    if snap.contract_version != ROBOT_LINEAGE_CONTRACT_VERSION {
        return Err(format!(
            "unsupported contractVersion '{}'; expected '{}'",
            snap.contract_version, ROBOT_LINEAGE_CONTRACT_VERSION
        ));
    }

    if let Some(expected) = &snap.digest {
        let actual = compute_robot_snapshot_digest(snap)?;
        if expected != &actual {
            diagnostics.push("SNAPSHOT_DIGEST_MISMATCH".into());
            fail_closed = true;
        }
    }

    let mut node_ids = BTreeSet::new();
    for n in &snap.nodes {
        if !node_ids.insert(n.artifact_id.as_str()) {
            diagnostics.push(format!("DUPLICATE_ARTIFACT_ID:{}", n.artifact_id));
            fail_closed = true;
        }
        if !CANONICAL_KINDS.contains(&n.kind.as_str()) {
            diagnostics.push(format!("NON_CANONICAL_KIND:{}", n.kind));
        }
    }

    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let dir = query.direction.to_ascii_lowercase();
    if dir != "downstream" && dir != "upstream" {
        return Err(format!("invalid direction '{}'", query.direction));
    }
    for e in &snap.edges {
        if !node_ids.contains(e.source_id.as_str()) || !node_ids.contains(e.target_id.as_str()) {
            diagnostics.push("DANGLING_ARTIFACT_EDGE".into());
            fail_closed = true;
            continue;
        }
        if !CANONICAL_RELATIONS.contains(&e.relation.as_str()) {
            diagnostics.push(format!("UNKNOWN_RELATION:{}", e.relation));
        }
        if dir == "downstream" {
            adj.entry(e.source_id.as_str())
                .or_default()
                .push(e.target_id.as_str());
        } else {
            adj.entry(e.target_id.as_str())
                .or_default()
                .push(e.source_id.as_str());
        }
    }

    let freshness = match query.now_epoch_sec {
        Some(now) if snap.captured_at_epoch_sec > now.saturating_add(FUTURE_SKEW_SECONDS) => {
            diagnostics.push("SNAPSHOT_FUTURE_TIMESTAMP".into());
            "FUTURE"
        }
        Some(now) if now.saturating_sub(snap.captured_at_epoch_sec) > snap.max_age_seconds => {
            diagnostics.push("SNAPSHOT_STALE".into());
            "STALE"
        }
        Some(_) => "FRESH",
        None => "UNKNOWN",
    };

    if !node_ids.contains(query.artifact_id.as_str()) {
        diagnostics.push("ORIGIN_ARTIFACT_NOT_FOUND".into());
        fail_closed = true;
    }

    let mut depth_by_artifact = BTreeMap::new();
    if !fail_closed {
        let cap = query.max_depth.min(256);
        let mut q = VecDeque::new();
        q.push_back((query.artifact_id.as_str(), 0usize));
        while let Some((cur, d)) = q.pop_front() {
            if d >= cap {
                continue;
            }
            if let Some(nexts) = adj.get(cur) {
                for &nxt in nexts {
                    if nxt != query.artifact_id.as_str() && !depth_by_artifact.contains_key(nxt) {
                        depth_by_artifact.insert(nxt.to_string(), d + 1);
                        q.push_back((nxt, d + 1));
                    }
                }
            }
        }
    }

    let status = if fail_closed {
        "REJECTED"
    } else if freshness == "STALE" || freshness == "FUTURE" {
        "INCONCLUSIVE"
    } else {
        "OK"
    };

    Ok(RobotImpactResult {
        contract_version: ROBOT_LINEAGE_CONTRACT_VERSION.into(),
        status: status.into(),
        snapshot_id: snap.snapshot_id.clone(),
        origin_artifact_id: query.artifact_id.clone(),
        direction: dir,
        freshness: freshness.into(),
        impacted_artifacts: depth_by_artifact.keys().cloned().collect(),
        depth_by_artifact,
        diagnostics,
        provenance_note: PROVENANCE_NON_CAUSAL_NOTE.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn robot_snapshot_seal_query_and_tamper_rejection() {
        let snap = seal_robot_snapshot(RobotGraphSnapshot {
            contract_version: ROBOT_LINEAGE_CONTRACT_VERSION.into(),
            snapshot_id: "snap-1".into(),
            captured_at_epoch_sec: 1_700_000_000,
            max_age_seconds: 3600,
            nodes: vec![
                RobotArtifactNode {
                    artifact_id: "ep-1".into(),
                    kind: "Episode".into(),
                    status: Some("PASS".into()),
                },
                RobotArtifactNode {
                    artifact_id: "ds-1".into(),
                    kind: "Dataset".into(),
                    status: Some("READY".into()),
                },
                RobotArtifactNode {
                    artifact_id: "ckpt-1".into(),
                    kind: "Checkpoint".into(),
                    status: Some("PUBLISHED".into()),
                },
            ],
            edges: vec![
                RobotArtifactEdge {
                    source_id: "ep-1".into(),
                    target_id: "ds-1".into(),
                    relation: "DERIVED_FROM".into(),
                },
                RobotArtifactEdge {
                    source_id: "ds-1".into(),
                    target_id: "ckpt-1".into(),
                    relation: "TRAINED_ON".into(),
                },
            ],
            digest: None,
        })
        .unwrap();

        let res = query_robot_impact(&RobotImpactQuery {
            snapshot: snap.clone(),
            artifact_id: "ep-1".into(),
            direction: "downstream".into(),
            max_depth: 10,
            now_epoch_sec: Some(1_700_000_100),
        })
        .unwrap();
        assert_eq!(res.status, "OK");
        assert_eq!(res.impacted_artifacts, vec!["ckpt-1", "ds-1"]);

        let mut tampered = snap;
        tampered.snapshot_id = "snap-tampered".into();
        let bad = query_robot_impact(&RobotImpactQuery {
            snapshot: tampered,
            artifact_id: "ep-1".into(),
            direction: "downstream".into(),
            max_depth: 10,
            now_epoch_sec: Some(1_700_000_100),
        })
        .unwrap();
        assert_eq!(bad.status, "REJECTED");
        assert!(bad
            .diagnostics
            .contains(&"SNAPSHOT_DIGEST_MISMATCH".to_string()));
    }
}
