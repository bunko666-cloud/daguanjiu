use serde_json::{Map, Value};
use subtle::ConstantTimeEq;

/// Produce deterministic compact canonical JSON (recursively sorted object keys).
pub fn canonical_json(value: &Value) -> String {
    let normalized = sort_value(value);
    serde_json::to_string(&normalized).expect("serde_json::Value serialization cannot fail")
}

fn sort_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted = Map::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                if let Some(v) = map.get(k) {
                    sorted.insert(k.clone(), sort_value(v));
                }
            }
            Value::Object(sorted)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sort_value).collect()),
        other => other.clone(),
    }
}

/// Domain-separated BLAKE3 hex digest (64 lowercase hex chars).
pub fn blake3_hex(domain: &str, data: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new_derive_key(domain);
    hasher.update(&(data.len() as u64).to_be_bytes());
    hasher.update(data);
    hasher.finalize().to_hex().to_string()
}

/// Constant-time string equality check.
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).unwrap_u8() == 1
}
