//! Hard <=16 KB stdout budget enforcement with deterministic progressive trimming and
//! lazy overflow archival to `/outputs/<action>_full.json`.

use crate::sandbox::write_output_artifact;
use crate::STDOUT_BUDGET_BYTES;
use serde_json::{json, Value};
use std::path::Path;

/// Finalizes a response JSON object so its compact single-line serialization is guaranteed
/// `<= STDOUT_BUDGET_BYTES` (16,384 bytes). When trimming occurs and `out_dir` is mounted,
/// writes the full untrimmed JSON to `<action>_full.json`.
pub fn enforce_stdout_budget(
    mut payload: Value,
    action_name: &str,
    out_dir: Option<&Path>,
) -> Value {
    // The budget object adds fewer than 100 bytes. Measure the unmodified
    // response once, without cloning the full parts array for a size probe.
    let raw = serde_json::to_vec(&payload).unwrap_or_default();
    if raw.len() <= STDOUT_BUDGET_BYTES {
        set_budget_field(&mut payload, false, raw.len(), None);
        let len = serde_json::to_vec(&payload).map_or(usize::MAX, |b| b.len());
        if len <= STDOUT_BUDGET_BYTES {
            set_budget_bytes(&mut payload, len);
            // If digit count of `bytes` increased by 1, re-measure once.
            let final_len = serde_json::to_vec(&payload).map_or(usize::MAX, |b| b.len());
            if final_len <= STDOUT_BUDGET_BYTES {
                if final_len != len {
                    set_budget_bytes(&mut payload, final_len);
                }
                return payload;
            }
        }
    }
    let overflow_file = out_dir.and_then(|dir| {
        let fname = format!("{action_name}_full.json");
        write_output_artifact(dir, &fname, "json", &raw)
            .ok()
            .map(|meta| meta.name)
    });
    drop(raw);

    // Progressive deterministic trimming of large arrays & nested arrays.
    for cap in [32usize, 16, 8, 4, 2, 1, 0] {
        trim_large_fields(&mut payload, cap);
        set_budget_field(&mut payload, true, 0, overflow_file.as_deref());
        let len = serde_json::to_vec(&payload)
            .map(|s| s.len())
            .unwrap_or(usize::MAX);
        if len <= STDOUT_BUDGET_BYTES {
            set_budget_bytes(&mut payload, len);
            let final_len = serde_json::to_vec(&payload).map_or(len, |b| b.len());
            if final_len <= STDOUT_BUDGET_BYTES {
                if final_len != len {
                    set_budget_bytes(&mut payload, final_len);
                }
                return payload;
            }
        }
    }

    // Last-resort string truncation if a single text field (e.g., GBNF/spec) still overflows.
    for key in ["spec", "text", "stepSummary", "features", "partHashes", "parts", "issues", "items"] {
        if let Some(obj) = payload.as_object_mut() {
            if let Some(val) = obj.get_mut(key) {
                match val {
                    Value::String(s) if s.len() > 4096 => {
                        let mut cut = 4096;
                        while cut > 0 && !s.is_char_boundary(cut) {
                            cut -= 1;
                        }
                        s.truncate(cut);
                        s.push_str("...[truncated]");
                    }
                    Value::Array(arr) => arr.clear(),
                    Value::Object(map) => map.clear(),
                    _ => {}
                }
            }
        }
        set_budget_field(&mut payload, true, 0, overflow_file.as_deref());
        let len = serde_json::to_vec(&payload)
            .map(|s| s.len())
            .unwrap_or(usize::MAX);
        if len <= STDOUT_BUDGET_BYTES {
            set_budget_bytes(&mut payload, len);
            let final_len = serde_json::to_vec(&payload).map_or(len, |b| b.len());
            if final_len <= STDOUT_BUDGET_BYTES {
                if final_len != len {
                    set_budget_bytes(&mut payload, final_len);
                }
                return payload;
            }
        }
    }

    // A large nested map or arbitrary string can survive the array passes.
    let mut minimal = json!({});
    for key in [
        "schemaVersion",
        "tool",
        "version",
        "action",
        "status",
        "valid",
        "partCount",
        "issueCount",
        "wtBad",
        "nmBad",
        "bboxGlobal",
        "error",
    ] {
        if let Some(value) = payload.get(key) {
            if serde_json::to_vec(value).is_ok_and(|b| b.len() <= 1024) {
                minimal[key] = value.clone();
            }
        }
    }
    let len = serde_json::to_vec(&minimal).map_or(0, |s| s.len());
    set_budget_field(&mut minimal, true, len, overflow_file.as_deref());
    minimal
}

fn set_budget_field(
    payload: &mut Value,
    truncated: bool,
    bytes: usize,
    overflow_file: Option<&str>,
) {
    if let Some(obj) = payload.as_object_mut() {
        let mut budget = serde_json::Map::new();
        budget.insert("truncated".into(), json!(truncated));
        budget.insert("bytes".into(), json!(bytes));
        budget.insert("limit".into(), json!(STDOUT_BUDGET_BYTES));
        if let Some(f) = overflow_file {
            budget.insert("overflowFile".into(), json!(f));
        }
        obj.insert("budget".into(), Value::Object(budget));
    }
}

fn set_budget_bytes(payload: &mut Value, bytes: usize) {
    if let Some(b) = payload.get_mut("budget").and_then(Value::as_object_mut) {
        b.insert("bytes".into(), json!(bytes));
    }
}

fn trim_large_fields(val: &mut Value, max_items: usize) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if matches!(
                    k.as_str(),
                    "artifacts" | "budget" | "error" | "bboxGlobal" | "genusCounts"
                ) {
                    continue;
                }
                match v {
                    Value::Array(arr) if arr.len() > max_items => {
                        arr.truncate(max_items);
                    }
                    Value::Object(_) | Value::Array(_) => {
                        trim_large_fields(v, max_items);
                    }
                    _ => {}
                }
            }
        }
        Value::Array(arr) => {
            if arr.len() > max_items {
                arr.truncate(max_items);
            }
            for item in arr.iter_mut() {
                trim_large_fields(item, max_items);
            }
        }
        _ => {}
    }
}
