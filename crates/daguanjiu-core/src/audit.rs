use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canonical::{canonical_json, ct_eq_str};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub prev_hash: String,
    #[serde(alias = "payload")]
    pub record: Value,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditVerifyResult {
    pub valid: bool,
    pub count: usize,
    pub first_broken_index: Option<usize>,
    pub head_hash: Option<String>,
}

pub fn audit_link(prev_hash: &str, record: &Value, context: &str) -> String {
    let canon = canonical_json(record);
    let mut hasher = blake3::Hasher::new_derive_key("daguanjiu-audit-chain-v1");
    hasher.update(&(prev_hash.len() as u32).to_be_bytes());
    hasher.update(prev_hash.as_bytes());
    hasher.update(&(context.len() as u32).to_be_bytes());
    hasher.update(context.as_bytes());
    hasher.update(&(canon.len() as u64).to_be_bytes());
    hasher.update(canon.as_bytes());
    hasher.finalize().to_hex().to_string()
}

pub fn audit_verify(entries: &[AuditEntry], context: &str) -> AuditVerifyResult {
    if entries.is_empty() {
        return AuditVerifyResult {
            valid: true,
            count: 0,
            first_broken_index: None,
            head_hash: None,
        };
    }

    let mut expected_prev: Option<&str> = None;
    for (idx, entry) in entries.iter().enumerate() {
        if let Some(prev) = expected_prev {
            if !ct_eq_str(&entry.prev_hash, prev) {
                return AuditVerifyResult {
                    valid: false,
                    count: entries.len(),
                    first_broken_index: Some(idx),
                    head_hash: Some(entries[entries.len() - 1].hash.clone()),
                };
            }
        }
        let recomputed = audit_link(&entry.prev_hash, &entry.record, context);
        let entry_lc = entry.hash.to_ascii_lowercase();
        if !ct_eq_str(&recomputed, &entry_lc) {
            return AuditVerifyResult {
                valid: false,
                count: entries.len(),
                first_broken_index: Some(idx),
                head_hash: Some(entries[entries.len() - 1].hash.clone()),
            };
        }
        expected_prev = Some(entry.hash.as_str());
    }

    AuditVerifyResult {
        valid: true,
        count: entries.len(),
        first_broken_index: None,
        head_hash: Some(entries[entries.len() - 1].hash.clone()),
    }
}
