//! Frozen complex SQL conformance suite (`harden-complex-sql-conformance`).
//!
//! Covers nested/recursive CTEs, shadowing, correlated subqueries, set operations,
//! windows, lateral joins, aliases, quoted identifiers across all 8 dialects,
//! parser boundaries, and AST depth/size limits.

use serde_json::Value;
use sqlward_adapter_polyglot::{
    analyze_sql_with_options, expected_from_fixture_value, parse_expressions_bounded,
    AnalyzeOptions, CatalogMap, MAX_DEFAULT_AST_DEPTH, MAX_DEFAULT_AST_NODES,
};
use sqlward_lineage::compare_edges;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

fn with_large_stack<F, R>(f: F) -> R
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    std::thread::Builder::new()
        .stack_size(32 * 1024 * 1024)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap()
}

#[test]
fn complex_sql_conformance_frozen_suite() {
    with_large_stack(|| {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/complex_conformance.json");
        let raw = fs::read_to_string(&path).expect("complex_conformance.json");
        let root: Value = serde_json::from_str(&raw).expect("valid fixture json");
        let cases = root["cases"].as_array().expect("cases array");
        assert!(
            cases.len() >= 25,
            "expected comprehensive conformance suite"
        );

        let mut failures = Vec::new();
        for c in cases {
            let id = c["id"].as_str().unwrap();
            let dialect = c["dialect"].as_str().unwrap();
            let sql = c["sql"].as_str().unwrap();
            let expected_status = c["expectedStatus"].as_str().unwrap();
            let catalog: Option<CatalogMap> = c.get("catalogSchema").and_then(|cat| {
                let obj = cat.as_object()?;
                let mut m = BTreeMap::new();
                for (k, v) in obj {
                    let cols = v
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    m.insert(k.clone(), cols);
                }
                Some(m)
            });
            let opts = AnalyzeOptions {
                catalog: catalog.as_ref(),
                default_schema: c["defaultSchema"].as_str(),
                case_sensitive_relations: None,
            };
            let res = analyze_sql_with_options(sql, dialect, opts);
            match expected_status {
                "ERROR" => {
                    if let Ok(ok) = res {
                        failures.push(format!(
                            "{id}: expected ERROR, got OK edges={} notes={:?}",
                            ok.edges.len(),
                            ok.notes
                        ));
                    }
                }
                "INCONCLUSIVE" => match res {
                    Err(e) => failures.push(format!("{id}: expected INCONCLUSIVE, got Err({e})")),
                    Ok(ok) => {
                        if !ok.edges.is_empty() {
                            failures.push(format!(
                                "{id}: INCONCLUSIVE must not fabricate edges, got {:?}",
                                ok.edges
                            ));
                        }
                        if let Some(req_notes) = c["expectedNotesContains"].as_array() {
                            for rn in req_notes {
                                let needle = rn.as_str().unwrap();
                                if !ok.notes.iter().any(|n| n.contains(needle)) {
                                    failures.push(format!(
                                        "{id}: missing expected note {needle}; got {:?}",
                                        ok.notes
                                    ));
                                }
                            }
                        }
                    }
                },
                "OK" => match res {
                    Err(e) => failures.push(format!("{id}: expected OK, got Err({e})")),
                    Ok(ok) => {
                        let direct = c["expectedDirect"].as_array().cloned().unwrap_or_default();
                        let indirect = c["expectedIndirect"]
                            .as_array()
                            .cloned()
                            .unwrap_or_default();
                        let (exp_d, exp_i) = expected_from_fixture_value(&direct, &indirect);
                        let rep = compare_edges(&ok.edges, &exp_d, &exp_i);
                        if !rep.is_match() {
                            failures.push(format!(
                                "{id}: mismatch missing={:?} unexpected={:?} notes={:?}",
                                rep.missing_in_actual, rep.unexpected_in_actual, ok.notes
                            ));
                        }
                        if let Some(forbidden) = c["forbiddenSourceTables"].as_array() {
                            for ft in forbidden {
                                let bad = ft.as_str().unwrap();
                                if ok.edges.iter().any(|e| e.source_table == bad) {
                                    failures.push(format!(
                                        "{id}: fabricated forbidden source table {bad}"
                                    ));
                                }
                            }
                        }
                    }
                },
                other => failures.push(format!("{id}: unknown expectedStatus {other}")),
            }
        }
        assert!(
            failures.is_empty(),
            "complex conformance failures ({}):\n{}",
            failures.len(),
            failures.join("\n")
        );
    });
}

#[test]
fn parser_enforces_depth_node_and_byte_limits_fail_closed() {
    with_large_stack(|| {
        // Deep paren nesting exceeds MAX_DEFAULT_AST_DEPTH
        let deep = format!(
            "SELECT {}id{} FROM ods.orders",
            "(".repeat(MAX_DEFAULT_AST_DEPTH + 10),
            ")".repeat(MAX_DEFAULT_AST_DEPTH + 10)
        );
        let err = parse_expressions_bounded(
            &deep,
            "postgres",
            1_000_000,
            MAX_DEFAULT_AST_NODES,
            MAX_DEFAULT_AST_DEPTH,
        )
        .unwrap_err();
        assert!(err.to_string().contains("depth"), "unexpected err: {err}");

        // Tight AST node bound rejected
        let err_nodes = parse_expressions_bounded(
            "SELECT a + b + c + d FROM ods.orders",
            "postgres",
            1_000_000,
            3,
            MAX_DEFAULT_AST_DEPTH,
        )
        .unwrap_err();
        assert!(
            err_nodes.to_string().contains("node limit"),
            "unexpected err: {err_nodes}"
        );

        // Tight byte bound rejected
        let err_bytes = parse_expressions_bounded(
            "SELECT id FROM ods.orders",
            "postgres",
            8,
            MAX_DEFAULT_AST_NODES,
            MAX_DEFAULT_AST_DEPTH,
        )
        .unwrap_err();
        assert!(
            err_bytes.to_string().contains("byte limit"),
            "unexpected err: {err_bytes}"
        );
    });
}

#[test]
fn window_and_aggregate_filter_where_clauses_preserve_column_lineage() {
    with_large_stack(|| {
        let mut catalog: CatalogMap = BTreeMap::new();
        catalog.insert(
            "ods.orders".into(),
            vec![
                "order_id".into(),
                "customer_id".into(),
                "amount".into(),
                "status".into(),
            ],
        );
        catalog.insert(
            "dws.win_out".into(),
            vec!["customer_id".into(), "paid_total".into(), "paid_cnt".into()],
        );
        let opts = AnalyzeOptions {
            catalog: Some(&catalog),
            default_schema: None,
            case_sensitive_relations: None,
        };
        let sql = "INSERT INTO dws.win_out (customer_id, paid_total, paid_cnt) \
                   SELECT o.customer_id, \
                          SUM(o.amount) FILTER (WHERE o.status = 'PAID') OVER (PARTITION BY o.customer_id ORDER BY o.order_id), \
                          COUNT(*) FILTER (WHERE o.status = 'PAID') \
                   FROM ods.orders o";
        let res = analyze_sql_with_options(sql, "postgres", opts).expect("analyze");
        assert!(
            res.edges
                .iter()
                .any(|e| e.source_column == "status" && e.target_column == "paid_total"),
            "expected status -> paid_total edge from window FILTER (WHERE ...); edges={:?}",
            res.edges
        );
        assert!(
            res.edges
                .iter()
                .any(|e| e.source_column == "status" && e.target_column == "paid_cnt"),
            "expected status -> paid_cnt edge from COUNT(*) FILTER (WHERE ...); edges={:?}",
            res.edges
        );
    });
}
