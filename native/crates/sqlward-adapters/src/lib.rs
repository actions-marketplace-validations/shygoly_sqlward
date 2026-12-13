//! Pure-Rust, zero-Python, `wasm32`-compatible domain adapters for SqlWard v0.3.0.
//!
//! Covers:
//! - `bind`: `binding-report/v1` deterministic schema grounding (zero lineage edges)
//! - `dbt`: `dbt-project-analysis/v1` offline dbt DAG / inferred column lineage / observed execution
//! - `omop`: `semantic-lineage-extension/v1`, `omop-lineage-profile/v1`, `mapping-impact-analysis/v1`
//! - `robot`: `robot-artifact-lineage/v1` read-only bounded RobotDataOps snapshot impact
//! - `interop`: `control-plane-interop/v1` opt-in sanitized usage telemetry & offline HMAC entitlement

pub mod bind;
pub mod context_retrieval;
pub mod dbt;
pub mod interop;
pub mod omop;
pub mod robot;

use sha2::{Digest, Sha256};

pub const ADAPTERS_VERSION: &str = "0.6.1";

pub(crate) fn canonical_sha256<T: serde::Serialize>(value: &T) -> Result<String, String> {
    let v = serde_json::to_value(value).map_err(|e| format!("serialize: {e}"))?;
    let sorted = sort_json_keys(v);
    let raw = serde_json::to_vec(&sorted).map_err(|e| format!("canonical json: {e}"))?;
    let mut h = Sha256::new();
    h.update(&raw);
    Ok(hex_lower(&h.finalize()))
}

pub(crate) fn sort_json_keys(v: serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(String, serde_json::Value)> = map.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let mut out = serde_json::Map::new();
            for (k, val) in entries {
                out.insert(k, sort_json_keys(val));
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.into_iter().map(sort_json_keys).collect())
        }
        other => other,
    }
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
