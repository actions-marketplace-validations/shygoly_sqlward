//! `JoinPlanner` extension trait and default OSS `StarJoinPlanner`.
//!
//! Solves multi-hop, composite-key join paths for safe `1:1` and `N:1` star joins and
//! refuses `1:N` / `N:M` fan-out joins (`FANOUT_RISK_UNRESOLVED`) and cross-fact queries
//! (`MULTI_FACT_UNSUPPORTED`) by default.

use crate::compiler::PreparedSemanticSnapshot;
use crate::types::{Cardinality, JoinType, SemanticDiagnostic};
use serde_json::json;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CteDefinition {
    pub cte_name: String,
    pub sql: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinStep {
    pub from_logical_table_id: String,
    pub from_alias: String,
    pub to_logical_table_id: String,
    pub to_alias: String,
    /// Target relation reference in SQL (physical table or CTE name).
    pub target_sql_relation: String,
    pub join_type: JoinType,
    /// Composite join key pairs: `(left_col_on_from_alias, right_col_on_to_alias)`.
    pub on_conditions: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinPlan {
    pub strategy: String,
    pub base_logical_table_id: String,
    pub base_alias: String,
    pub base_sql_relation: String,
    pub joins: Vec<JoinStep>,
    pub table_aliases: BTreeMap<String, String>,
    pub ctes: Vec<CteDefinition>,
    pub tables_used: Vec<String>,
    /// Active Kimball bridge allocation weights traversed during planning: `(bridge_alias, weight_column)`.
    pub bridge_weights: Vec<(String, String)>,
}

/// Extension trait for plugging custom join planners (e.g. multi-fact Chasm-Trap CTE planners
/// or federated planners) into `compile_semantic_query_with` without modifying OSS core.
pub trait JoinPlanner: Send + Sync {
    fn plan(
        &self,
        snapshot: &PreparedSemanticSnapshot,
        required_fact_tables: &[String],
        required_tables: &[String],
    ) -> Result<JoinPlan, Vec<SemanticDiagnostic>>;
}

/// Default OSS single-warehouse star-join planner.
///
/// - Allows at most 1 distinct `FACT` table (`MULTI_FACT_UNSUPPORTED` otherwise).
/// - Traverses only safe `1:1` and `N:1` edges (including reverse `1:N` edges which are `N:1`).
/// - Rejects paths that require traversing `1:N` or `N:M` fan-out edges with `FANOUT_RISK_UNRESOLVED`.
#[derive(Debug, Default, Clone, Copy)]
pub struct StarJoinPlanner;

#[derive(Debug, Clone)]
pub(crate) struct GraphEdge {
    pub from: String,
    pub to: String,
    pub effective_cardinality: Cardinality,
    pub original_from: String,
    pub original_to: String,
    pub original_cardinality: Cardinality,
    pub join_type: JoinType,
    pub on_conditions: Vec<(String, String)>,
    pub join_cost: u32,
    /// When `Some((bridge_lt_id, weight_column))`, this `1:N` / `N:M` edge enters a `TableRole::Bridge`
    /// table carrying a schema-validated Kimball allocation weight column.
    pub bridge_allocation_weight: Option<(String, String)>,
}

impl GraphEdge {
    pub(crate) fn is_weighted_bridge_safe(&self) -> bool {
        self.effective_cardinality.is_safe_star_join() || self.bridge_allocation_weight.is_some()
    }
}

pub(crate) fn cte_name_for_logical_table(logical_table_id: &str) -> String {
    if logical_table_id.starts_with("lt_") {
        logical_table_id.to_string()
    } else {
        format!("lt_{logical_table_id}")
    }
}

impl JoinPlanner for StarJoinPlanner {
    fn plan(
        &self,
        snapshot: &PreparedSemanticSnapshot,
        required_fact_tables: &[String],
        required_tables: &[String],
    ) -> Result<JoinPlan, Vec<SemanticDiagnostic>> {
        let mut unique_facts: Vec<String> = required_fact_tables.to_vec();
        unique_facts.sort();
        unique_facts.dedup();

        if unique_facts.len() > 1 {
            return Err(vec![SemanticDiagnostic::error(
                "MULTI_FACT_UNSUPPORTED",
                format!(
                    "OSS StarJoinPlanner supports at most one FACT table per query; requested fact tables: {}",
                    unique_facts.join(", ")
                ),
            )
            .with_details(json!({
                "factTables": unique_facts,
            }))]);
        }

        let base_id = if let Some(fact) = unique_facts.first() {
            fact.clone()
        } else if let Some(first) = required_tables.first() {
            first.clone()
        } else {
            return Err(vec![SemanticDiagnostic::error(
                "EMPTY_JOIN_PLAN",
                "No logical tables required by query",
            )]);
        };

        let mut table_aliases: BTreeMap<String, String> = BTreeMap::new();
        let mut next_alias_idx: usize = 0;
        let base_alias = format!("t{next_alias_idx}");
        next_alias_idx += 1;
        table_aliases.insert(base_id.clone(), base_alias.clone());

        let mut joins: Vec<JoinStep> = Vec::new();
        let mut ctes: Vec<CteDefinition> = Vec::new();
        let mut cte_seen: BTreeSet<String> = BTreeSet::new();
        let mut tables_used: BTreeSet<String> = BTreeSet::new();
        let mut bridge_weights: Vec<(String, String)> = Vec::new();
        let mut bridge_weight_seen: BTreeSet<(String, String)> = BTreeSet::new();

        let register_table = |lt_id: &str,
                              ctes: &mut Vec<CteDefinition>,
                              cte_seen: &mut BTreeSet<String>,
                              tables_used: &mut BTreeSet<String>|
         -> Result<String, Box<SemanticDiagnostic>> {
            let lt = snapshot.logical_tables.get(lt_id).ok_or_else(|| {
                Box::new(SemanticDiagnostic::error(
                    "UNKNOWN_LOGICAL_TABLE",
                    format!("Logical table `{lt_id}` not found in snapshot"),
                ))
            })?;
            if let Some(view_sql) = &lt.custom_view_sql {
                let cname = cte_name_for_logical_table(lt_id);
                if cte_seen.insert(cname.clone()) {
                    ctes.push(CteDefinition {
                        cte_name: cname.clone(),
                        sql: view_sql.clone(),
                    });
                }
                if let Some(parsed) = snapshot.custom_views.get(lt_id) {
                    for pt in &parsed.physical_tables {
                        tables_used.insert(pt.clone());
                    }
                }
                Ok(cname)
            } else if let Some(rel) = &lt.physical_relation {
                tables_used.insert(rel.clone());
                Ok(rel.clone())
            } else {
                Err(Box::new(SemanticDiagnostic::error(
                    "INVALID_LOGICAL_TABLE",
                    format!(
                        "Logical table `{lt_id}` has neither physicalRelation nor customViewSql"
                    ),
                )))
            }
        };

        let base_sql_relation =
            register_table(&base_id, &mut ctes, &mut cte_seen, &mut tables_used)
                .map_err(|d| vec![*d])?;

        // Sort required tables deterministically so join order & aliases are 100% deterministic.
        let mut targets: Vec<String> = required_tables.to_vec();
        targets.sort();
        targets.dedup();

        for target_id in targets {
            if table_aliases.contains_key(&target_id) {
                continue;
            }
            match find_safe_path(snapshot, &table_aliases, &target_id) {
                PathSearch::Safe(path) => {
                    for edge in path {
                        if table_aliases.contains_key(&edge.to) {
                            continue;
                        }
                        let from_alias = table_aliases
                            .get(&edge.from)
                            .cloned()
                            .expect("from table already aliased");
                        let to_alias = format!("t{next_alias_idx}");
                        next_alias_idx += 1;
                        table_aliases.insert(edge.to.clone(), to_alias.clone());

                        let target_sql_relation =
                            register_table(&edge.to, &mut ctes, &mut cte_seen, &mut tables_used)
                                .map_err(|d| vec![*d])?;

                        if let Some((bridge_lt_id, weight_col)) = &edge.bridge_allocation_weight {
                            if let Some(bridge_alias) = table_aliases.get(bridge_lt_id) {
                                let pair = (bridge_alias.clone(), weight_col.clone());
                                if bridge_weight_seen.insert(pair.clone()) {
                                    bridge_weights.push(pair);
                                }
                            }
                        }

                        joins.push(JoinStep {
                            from_logical_table_id: edge.from,
                            from_alias,
                            to_logical_table_id: edge.to,
                            to_alias,
                            target_sql_relation,
                            join_type: edge.join_type,
                            on_conditions: edge.on_conditions,
                        });
                    }
                }
                PathSearch::FanoutBlocked(offending_edge) => {
                    return Err(vec![SemanticDiagnostic::error(
                        "FANOUT_RISK_UNRESOLVED",
                        format!(
                            "Cannot join `{}` to `{}` via {} edge (`{}` -> `{}`): fan-out risk is blocked by default StarJoinPlanner",
                            offending_edge.from,
                            offending_edge.to,
                            offending_edge.effective_cardinality.as_str(),
                            offending_edge.original_from,
                            offending_edge.original_to,
                        ),
                    )
                    .with_details(json!({
                        "fromLogicalTableId": offending_edge.from,
                        "toLogicalTableId": offending_edge.to,
                        "cardinality": offending_edge.effective_cardinality.as_str(),
                        "originalFromLogicalTableId": offending_edge.original_from,
                        "originalToLogicalTableId": offending_edge.original_to,
                        "originalCardinality": offending_edge.original_cardinality.as_str(),
                    }))]);
                }
                PathSearch::Unreachable => {
                    return Err(vec![SemanticDiagnostic::error(
                        "UNREACHABLE_LOGICAL_TABLE",
                        format!(
                            "No join path connects anchor table `{base_id}` to required logical table `{target_id}`"
                        ),
                    )
                    .with_details(json!({
                        "anchorLogicalTableId": base_id,
                        "targetLogicalTableId": target_id,
                    }))]);
                }
            }
        }

        Ok(JoinPlan {
            strategy: "STAR_JOIN".into(),
            base_logical_table_id: base_id,
            base_alias,
            base_sql_relation,
            joins,
            table_aliases,
            ctes,
            tables_used: tables_used.into_iter().collect(),
            bridge_weights,
        })
    }
}

#[derive(Clone, Copy)]
enum EdgeFilter {
    StrictNToOne,
    SafeOrWeightedBridge,
    Any,
}

enum PathSearch {
    Safe(Vec<GraphEdge>),
    FanoutBlocked(GraphEdge),
    Unreachable,
}

/// Checks whether `target_lt` is reachable from `anchor_lt` strictly via `1:1` / `N:1` edges
/// (excluding `1:N`, `N:M`, and even weighted bridge fan-out edges).
pub(crate) fn is_strict_n_to_one_reachable(
    snapshot: &PreparedSemanticSnapshot,
    anchor_lt: &str,
    target_lt: &str,
) -> bool {
    if anchor_lt == target_lt {
        return true;
    }
    let mut starts = BTreeMap::new();
    starts.insert(anchor_lt.to_string(), "t0".to_string());
    dijkstra_path(snapshot, &starts, target_lt, EdgeFilter::StrictNToOne).is_some()
}

fn find_safe_path(
    snapshot: &PreparedSemanticSnapshot,
    already_joined: &BTreeMap<String, String>,
    target: &str,
) -> PathSearch {
    // Pass 1a: Weighted Dijkstra over strict safe (1:1 / N:1) edges only.
    if let Some(path) = dijkstra_path(snapshot, already_joined, target, EdgeFilter::StrictNToOne) {
        return PathSearch::Safe(path);
    }
    // Pass 1b: Weighted Dijkstra allowing validated Kimball BRIDGE allocation-weight edges.
    if let Some(path) = dijkstra_path(
        snapshot,
        already_joined,
        target,
        EdgeFilter::SafeOrWeightedBridge,
    ) {
        return PathSearch::Safe(path);
    }
    // Pass 2: Search over all edges to see if an unweighted fan-out edge blocks the path.
    if let Some(any_path) = dijkstra_path(snapshot, already_joined, target, EdgeFilter::Any) {
        if let Some(offending) = any_path.into_iter().find(|e| !e.is_weighted_bridge_safe()) {
            return PathSearch::FanoutBlocked(offending);
        }
    }
    PathSearch::Unreachable
}

type PathCostKey = (u64, usize, u128, Vec<String>);

fn dijkstra_path(
    snapshot: &PreparedSemanticSnapshot,
    starts: &BTreeMap<String, String>,
    target: &str,
    filter: EdgeFilter,
) -> Option<Vec<GraphEdge>> {
    let mut best_cost: BTreeMap<String, PathCostKey> = BTreeMap::new();
    let mut best_edges: BTreeMap<String, Vec<GraphEdge>> = BTreeMap::new();
    let mut heap: BinaryHeap<Reverse<(PathCostKey, String)>> = BinaryHeap::new();

    for start in starts.keys() {
        let key: PathCostKey = (0, 0, 0, vec![start.clone()]);
        best_cost.insert(start.clone(), key.clone());
        best_edges.insert(start.clone(), Vec::new());
        heap.push(Reverse((key, start.clone())));
    }

    while let Some(Reverse((cost_key, curr))) = heap.pop() {
        if best_cost.get(&curr) != Some(&cost_key) {
            continue;
        }
        if curr == target {
            return best_edges.remove(&curr);
        }
        let Some(edges) = snapshot.join_graph.get(&curr) else {
            continue;
        };
        let curr_edges = best_edges.get(&curr).cloned().unwrap_or_default();

        for edge in edges {
            let allowed = match filter {
                EdgeFilter::StrictNToOne => edge.effective_cardinality.is_safe_star_join(),
                EdgeFilter::SafeOrWeightedBridge => edge.is_weighted_bridge_safe(),
                EdgeFilter::Any => true,
            };
            if !allowed {
                continue;
            }
            let target_size = snapshot
                .logical_tables
                .get(&edge.to)
                .and_then(|t| t.logical_size)
                .unwrap_or(1000);
            let mut next_nodes = cost_key.3.clone();
            next_nodes.push(edge.to.clone());
            let next_key: PathCostKey = (
                cost_key.0.saturating_add(u64::from(edge.join_cost.max(1))),
                cost_key.1 + 1,
                cost_key.2.saturating_add(u128::from(target_size)),
                next_nodes,
            );

            let is_better = match best_cost.get(&edge.to) {
                None => true,
                Some(prev) => next_key < *prev,
            };
            if is_better {
                let mut next_edges = curr_edges.clone();
                next_edges.push(edge.clone());
                best_cost.insert(edge.to.clone(), next_key.clone());
                best_edges.insert(edge.to.clone(), next_edges);
                heap.push(Reverse((next_key, edge.to.clone())));
            }
        }
    }
    None
}
