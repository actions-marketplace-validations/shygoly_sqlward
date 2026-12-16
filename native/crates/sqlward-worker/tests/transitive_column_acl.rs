//! Frozen transitive column ACL & multi-layer view penetration suite (`implement-transitive-column-acl`).

use serde_json::Value;
use sqlward_policy::m6_policy::{PolicyDecision, PolicySnapshot, TrustedPrincipal};
use sqlward_policy::m6_receipt::{
    issue_decision_receipt_v1, verify_decision_receipt_v1, ReceiptKey, ReceiptKeyRegistry,
    ReceiptKeyState, ReceiptParseEvidence, ReceiptSubject, ReceiptVerificationStatus,
};
use sqlward_worker::{evaluate_sql_policy_v1_isolated, WorkerLimits};
use std::fs;
use std::path::PathBuf;

#[test]
fn transitive_column_acl_frozen_suite_and_signed_receipts() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/transitive_column_acl.json");
    let raw = fs::read_to_string(&path).expect("fixture");
    let root: Value = serde_json::from_str(&raw).expect("json");
    let base_snap: PolicySnapshot =
        serde_json::from_value(root["baseSnapshot"].clone()).expect("snapshot");
    let analyst: TrustedPrincipal =
        serde_json::from_value(root["analystPrincipal"].clone()).expect("analyst");
    let auditor: TrustedPrincipal =
        serde_json::from_value(root["auditorPrincipal"].clone()).expect("auditor");
    let blocked_auditor: TrustedPrincipal =
        serde_json::from_value(root["blockedAuditorPrincipal"].clone()).expect("blocked");
    let cases = root["cases"].as_array().expect("cases");
    assert!(cases.len() >= 22);

    let limits = WorkerLimits::default();
    let mut failures = Vec::new();
    let mut allow_report_for_receipt = None;

    for c in cases {
        let id = c["id"].as_str().unwrap();
        let dialect = c["dialect"].as_str().unwrap();
        let sql = c["sql"].as_str().unwrap();
        let expected_dec = c["expectedDecision"].as_str().unwrap();
        let expected_reason = c["expectedReason"].as_str().unwrap();
        let principal = match c["principal"].as_str().unwrap() {
            "auditor" => &auditor,
            "blockedAuditor" => &blocked_auditor,
            _ => &analyst,
        };
        let mut snap = base_snap.clone();
        if c["catalogStale"].as_bool().unwrap_or(false) {
            snap.catalog_stale = true;
        }
        let report = evaluate_sql_policy_v1_isolated(
            sql,
            dialect,
            &snap,
            Some(principal),
            None,
            true,
            &limits,
        )
        .expect("eval");
        let actual_dec = serde_json::to_value(report.decision)
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        if actual_dec != expected_dec {
            failures.push(format!(
                "{id}: decision expected={expected_dec} actual={actual_dec} reasons={:?}",
                report.reason_codes
            ));
        } else if !report.reason_codes.iter().any(|r| r == expected_reason) {
            failures.push(format!(
                "{id}: expected reason {expected_reason}, got {:?}",
                report.reason_codes
            ));
        }
        if id == "acl20_role_allow_grant_permits_salary_for_auditor"
            && report.decision == PolicyDecision::Allow
        {
            allow_report_for_receipt = Some(report);
        }
    }

    assert!(
        failures.is_empty(),
        "transitive column ACL failures ({}):\n{}",
        failures.len(),
        failures.join("\n")
    );

    // Verify signed receipt binding & cross-tenant rejection on column-ACL decision!
    let report = allow_report_for_receipt.expect("acl20 allow report");
    let key = ReceiptKey::new(
        "k-v04-1",
        "super-secret-synthetic-test-key-32bytes!",
        ReceiptKeyState::Active,
    )
    .unwrap();
    let registry = ReceiptKeyRegistry::new(vec![key]).unwrap();
    let evidence = ReceiptParseEvidence {
        evidence_version: "1.2".into(),
        contract_version: "1.0.0".into(),
        parser_version: "0.3.0".into(),
        sqlglot_version: "n/a-native-polyglot".into(),
        dependency_lock_digest: "polyglot-sql@0.14.4".into(),
        build_source_identity: "native-cli:0.3.0".into(),
        dialect: "postgres".into(),
        identifier_policy: "postgres:unquoted-lower,quoted-case-sensitive".into(),
        dialect_context: None,
        profile: "private".into(),
        default_schema_state: "absent".into(),
        default_schema_sha256: None,
        catalog_schema_state: "provided".into(),
        schema_sha256: Some("c".repeat(64)),
        input_sha256: report.sql_hash.clone(),
        effective_limits: serde_json::json!({"maxSqlBytes": 2_000_000}),
        effective_limits_sha256: "b".repeat(64),
        context_sha256: "a".repeat(64),
        statement_count: 1,
        diagnostic_codes: vec![],
        runtime_environment: None,
    };
    let subject = ReceiptSubject {
        tenant: "tenant-a".into(),
        target: "hr.employees".into(),
        principal: auditor.clone(),
    };
    let receipt = issue_decision_receipt_v1(
        Some(&evidence),
        &"d".repeat(64),
        &report,
        subject,
        &registry,
        "k-v04-1",
        "2026-12-03T00:00:00Z",
        "nonce-v04-acl-0001",
    )
    .expect("issue receipt");

    let ok_ver = verify_decision_receipt_v1(&receipt, &registry, "tenant-a");
    assert_eq!(ok_ver.status, ReceiptVerificationStatus::Verified);

    // Cross-tenant replay MUST fail closed
    let bad_tenant = verify_decision_receipt_v1(&receipt, &registry, "tenant-b");
    assert_ne!(bad_tenant.status, ReceiptVerificationStatus::Verified);
}

#[test]
fn transitive_column_acl_blocks_hidden_select_clauses_and_joins_in_queries_and_views() {
    let mut snap: PolicySnapshot = serde_json::from_value(serde_json::json!({
        "policyId": "pol-acl-r1-remediation",
        "policyVersion": "1.0.0",
        "profile": "read-only",
        "deniedLabels": ["PII"],
        "allowedRoles": ["analyst"],
        "allowedTenants": ["tenant-a"],
        "catalogVersion": "cat-r1",
        "enforceColumnAcl": true,
        "relations": {
            "ods.customers": {
                "kind": "table",
                "sensitivityLabels": [],
                "columns": ["customer_id", "region", "ssn", "email"],
                "columnLabels": { "ssn": ["PII"], "email": ["PII"] }
            },
            "ods.orders_pii": {
                "kind": "table",
                "sensitivityLabels": [],
                "columns": ["order_id", "customer_id", "ssn", "amount"],
                "columnLabels": { "ssn": ["PII"] }
            },
            "dws.v_distinct_on": {
                "kind": "view",
                "sensitivityLabels": [],
                "viewSql": "SELECT DISTINCT ON (ssn) customer_id FROM ods.customers"
            },
            "dws.v_win": {
                "kind": "view",
                "sensitivityLabels": [],
                "viewSql": "SELECT customer_id, COUNT(*) OVER w AS c FROM ods.customers WINDOW w AS (PARTITION BY ssn)"
            },
            "dws.v_qualify": {
                "kind": "view",
                "sensitivityLabels": [],
                "viewSql": "SELECT customer_id FROM ods.customers QUALIFY ROW_NUMBER() OVER (PARTITION BY ssn ORDER BY customer_id) = 1"
            }
        }
    }))
    .expect("snapshot");
    let principal = TrustedPrincipal {
        principal_id: "analyst-1".into(),
        tenant_id: Some("tenant-a".into()),
        roles: vec!["analyst".into()],
    };
    let limits = WorkerLimits::default();

    let must_deny = [
        ("postgres", "SELECT DISTINCT ON (ssn) customer_id FROM ods.customers"),
        ("postgres", "SELECT customer_id FROM dws.v_distinct_on"),
        ("postgres", "SELECT customer_id, COUNT(*) OVER w FROM ods.customers WINDOW w AS (PARTITION BY ssn)"),
        ("postgres", "SELECT customer_id, ROW_NUMBER() OVER w FROM ods.customers WINDOW w AS (ORDER BY ssn)"),
        ("postgres", "SELECT customer_id FROM dws.v_win"),
        ("spark", "SELECT customer_id FROM ods.customers QUALIFY ROW_NUMBER() OVER (PARTITION BY ssn ORDER BY customer_id) = 1"),
        ("spark", "SELECT customer_id FROM dws.v_qualify"),
        ("postgres", "SELECT o.order_id FROM ods.orders_pii o JOIN ods.customers c USING (ssn)"),
        ("postgres", "SELECT o.order_id FROM ods.orders_pii o NATURAL JOIN ods.customers c"),
        ("hive", "SELECT customer_id FROM ods.customers CLUSTER BY ssn"),
        ("hive", "SELECT customer_id FROM ods.customers DISTRIBUTE BY ssn SORT BY customer_id"),
        ("hive", "SELECT customer_id FROM ods.customers DISTRIBUTE BY customer_id SORT BY ssn"),
        ("postgres", "SELECT customer_id FROM ods.customers LIMIT (SELECT COUNT(ssn) FROM ods.customers)"),
        ("postgres", "SELECT customer_id FROM ods.customers OFFSET (SELECT COUNT(ssn) FROM ods.customers)"),
        ("postgres", "SELECT customer_id FROM ods.customers FETCH FIRST (SELECT COUNT(ssn) FROM ods.customers) ROWS ONLY"),
    ];

    for (dialect, sql) in must_deny {
        let rep = evaluate_sql_policy_v1_isolated(
            sql,
            dialect,
            &snap,
            Some(&principal),
            None,
            true,
            &limits,
        )
        .expect("eval");
        assert_eq!(
            rep.decision,
            PolicyDecision::Deny,
            "expected DENY for [{dialect}] {sql}, got {:?} ({:?})",
            rep.decision,
            rep.reason_codes
        );
        assert!(
            rep.reason_codes
                .iter()
                .any(|c| c == "POLICY_DENIED_SENSITIVITY_LABEL"),
            "missing POLICY_DENIED_SENSITIVITY_LABEL for {sql}: {:?}",
            rep.reason_codes
        );
    }

    // Safe JOIN USING on non-PII column remains ALLOW
    let safe_using = evaluate_sql_policy_v1_isolated(
        "SELECT o.order_id FROM ods.orders_pii o JOIN ods.customers c USING (customer_id)",
        "postgres",
        &snap,
        Some(&principal),
        None,
        true,
        &limits,
    )
    .expect("eval");
    assert_eq!(safe_using.decision, PolicyDecision::Allow);

    // NATURAL JOIN when one table has missing column catalog fails closed to NEED_CONTEXT
    snap.relations.get_mut("ods.orders_pii").unwrap().columns = None;
    let nat_incomplete = evaluate_sql_policy_v1_isolated(
        "SELECT o.order_id FROM ods.orders_pii o NATURAL JOIN ods.customers c",
        "postgres",
        &snap,
        Some(&principal),
        None,
        true,
        &limits,
    )
    .expect("eval");
    assert_eq!(nat_incomplete.decision, PolicyDecision::NeedContext);
}
