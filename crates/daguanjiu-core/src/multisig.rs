use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::canonical::{blake3_hex, canonical_json, ct_eq_str};
use crate::cert::{verify_cert, Certificate};
use crate::crypto::{hybrid_sign, hybrid_verify, ALG_HYBRID_SIG, FORMAT_V1};
use crate::error::{DgjError, Result};

const PROPOSAL_HASH_DOMAIN: &str = "dgj-proposal-v1";
const APPROVAL_DOMAIN: &str = "dgj-approval-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proposal {
    pub format: String,
    pub kind: String,
    pub proposal_id: String,
    pub action: String,
    pub payload: Value,
    pub threshold: i32,
    pub allowed_roles: Vec<String>,
    pub amount_twd: i64,
    pub created_at_epoch: i64,
    pub expires_at_epoch: i64,
    pub proposal_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Approval {
    pub format: String,
    pub kind: String,
    pub alg: String,
    pub proposal_id: String,
    pub proposal_hash: String,
    pub decision: String,
    pub signed_at_epoch: i64,
    pub note: String,
    pub subject_id: String,
    pub cert_serial: String,
    pub cert: Value,
    pub member_sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidSigner {
    pub subject_id: String,
    pub display_name: String,
    pub role: String,
    pub dept: String,
    pub serial: String,
    pub decision: String,
    pub signed_at_epoch: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectedEntry {
    pub index: usize,
    pub subject_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposalVerifyResult {
    pub approved: bool,
    pub reason: String,
    pub proposal_id: String,
    pub proposal_hash: String,
    pub threshold: i32,
    pub approve_count: usize,
    pub reject_count: usize,
    pub invalid_count: usize,
    pub valid_signers: Vec<ValidSigner>,
    pub rejected_entries: Vec<RejectedEntry>,
}

fn compute_proposal_hash(
    proposal_id: &str,
    action: &str,
    payload: &Value,
    threshold: i32,
    allowed_roles: &[String],
    amount_twd: i64,
    created_at_epoch: i64,
    expires_at_epoch: i64,
) -> String {
    let body = json!({
        "format": FORMAT_V1,
        "kind": "proposal",
        "proposal_id": proposal_id,
        "action": action,
        "payload": payload,
        "threshold": threshold,
        "allowed_roles": allowed_roles,
        "amount_twd": amount_twd,
        "created_at_epoch": created_at_epoch,
        "expires_at_epoch": expires_at_epoch,
    });
    blake3_hex(PROPOSAL_HASH_DOMAIN, canonical_json(&body).as_bytes())
}

#[allow(clippy::too_many_arguments)]
pub fn proposal_create(
    proposal_id: &str,
    action: &str,
    payload: &Value,
    threshold: i32,
    allowed_roles: Vec<String>,
    amount_twd: i64,
    created_at_epoch: i64,
    expires_at_epoch: i64,
) -> Result<Proposal> {
    if proposal_id.trim().is_empty() || action.trim().is_empty() {
        return Err(DgjError::InvalidParameter(
            "proposal_id and action must not be empty".into(),
        ));
    }
    if threshold <= 0 {
        return Err(DgjError::InvalidParameter(
            "threshold must be positive".into(),
        ));
    }
    if allowed_roles.is_empty() {
        return Err(DgjError::InvalidParameter(
            "allowed_roles must not be empty".into(),
        ));
    }
    if amount_twd < 0 {
        return Err(DgjError::InvalidParameter(
            "amount_twd must be non-negative".into(),
        ));
    }
    if expires_at_epoch > 0 && expires_at_epoch < created_at_epoch {
        return Err(DgjError::InvalidParameter(
            "expires_at_epoch must be >= created_at_epoch".into(),
        ));
    }
    let proposal_hash = compute_proposal_hash(
        proposal_id,
        action,
        payload,
        threshold,
        &allowed_roles,
        amount_twd,
        created_at_epoch,
        expires_at_epoch,
    );
    Ok(Proposal {
        format: FORMAT_V1.to_string(),
        kind: "proposal".to_string(),
        proposal_id: proposal_id.to_string(),
        action: action.to_string(),
        payload: payload.clone(),
        threshold,
        allowed_roles,
        amount_twd,
        created_at_epoch,
        expires_at_epoch,
        proposal_hash,
    })
}

fn approval_tbs_json(
    proposal_id: &str,
    proposal_hash: &str,
    decision: &str,
    signed_at_epoch: i64,
    note: &str,
    subject_id: &str,
    cert_serial: &str,
) -> String {
    let tbs = json!({
        "format": FORMAT_V1,
        "kind": "approval",
        "alg": ALG_HYBRID_SIG,
        "proposal_id": proposal_id,
        "proposal_hash": proposal_hash,
        "decision": decision,
        "signed_at_epoch": signed_at_epoch,
        "note": note,
        "subject_id": subject_id,
        "cert_serial": cert_serial,
    });
    canonical_json(&tbs)
}

pub fn proposal_sign(
    proposal_val: &Value,
    member_sk: &str,
    cert_val: &Value,
    decision: &str,
    signed_at_epoch: i64,
    note: &str,
) -> Result<Approval> {
    let proposal: Proposal = serde_json::from_value(proposal_val.clone())
        .map_err(|e| DgjError::InvalidJson(format!("invalid proposal json: {e}")))?;
    let expected_hash = compute_proposal_hash(
        &proposal.proposal_id,
        &proposal.action,
        &proposal.payload,
        proposal.threshold,
        &proposal.allowed_roles,
        proposal.amount_twd,
        proposal.created_at_epoch,
        proposal.expires_at_epoch,
    );
    if !ct_eq_str(&proposal.proposal_hash, &expected_hash) {
        return Err(DgjError::InvalidParameter(
            "proposal_hash does not match proposal body".into(),
        ));
    }

    let cert: Certificate = serde_json::from_value(cert_val.clone())
        .map_err(|e| DgjError::InvalidJson(format!("invalid cert json: {e}")))?;

    let dec = decision.trim().to_ascii_uppercase();
    if dec != "APPROVE" && dec != "REJECT" {
        return Err(DgjError::InvalidParameter(
            "decision must be APPROVE or REJECT".into(),
        ));
    }

    let tbs = approval_tbs_json(
        &proposal.proposal_id,
        &proposal.proposal_hash,
        &dec,
        signed_at_epoch,
        note,
        &cert.subject_id,
        &cert.serial,
    );
    let member_sig = hybrid_sign(member_sk, APPROVAL_DOMAIN, tbs.as_bytes())?;

    Ok(Approval {
        format: FORMAT_V1.to_string(),
        kind: "approval".to_string(),
        alg: ALG_HYBRID_SIG.to_string(),
        proposal_id: proposal.proposal_id,
        proposal_hash: proposal.proposal_hash,
        decision: dec,
        signed_at_epoch,
        note: note.to_string(),
        subject_id: cert.subject_id,
        cert_serial: cert.serial,
        cert: cert_val.clone(),
        member_sig,
    })
}

pub fn proposal_verify(
    proposal_val: &Value,
    approvals_val: &Value,
    ca_pk: &str,
    now_epoch: i64,
    crl_val: Option<&Value>,
) -> ProposalVerifyResult {
    let malformed = |reason: &str| ProposalVerifyResult {
        approved: false,
        reason: reason.to_string(),
        proposal_id: String::new(),
        proposal_hash: String::new(),
        threshold: 0,
        approve_count: 0,
        reject_count: 0,
        invalid_count: 0,
        valid_signers: Vec::new(),
        rejected_entries: Vec::new(),
    };

    let proposal: Proposal = match serde_json::from_value(proposal_val.clone()) {
        Ok(p) => p,
        Err(_) => return malformed("malformed_proposal"),
    };

    let expected_hash = compute_proposal_hash(
        &proposal.proposal_id,
        &proposal.action,
        &proposal.payload,
        proposal.threshold,
        &proposal.allowed_roles,
        proposal.amount_twd,
        proposal.created_at_epoch,
        proposal.expires_at_epoch,
    );
    if !ct_eq_str(&proposal.proposal_hash, &expected_hash) {
        return ProposalVerifyResult {
            approved: false,
            reason: "proposal_hash_mismatch".to_string(),
            proposal_id: proposal.proposal_id,
            proposal_hash: proposal.proposal_hash,
            threshold: proposal.threshold,
            approve_count: 0,
            reject_count: 0,
            invalid_count: 0,
            valid_signers: Vec::new(),
            rejected_entries: Vec::new(),
        };
    }

    let items = match approvals_val.as_array() {
        Some(a) => a,
        None => {
            return ProposalVerifyResult {
                approved: false,
                reason: "approvals_must_be_array".to_string(),
                proposal_id: proposal.proposal_id,
                proposal_hash: proposal.proposal_hash,
                threshold: proposal.threshold,
                approve_count: 0,
                reject_count: 0,
                invalid_count: 0,
                valid_signers: Vec::new(),
                rejected_entries: Vec::new(),
            }
        }
    };

    let mut seen_subjects: HashSet<String> = HashSet::new();
    let mut valid_signers: Vec<ValidSigner> = Vec::new();
    let mut rejected_entries: Vec<RejectedEntry> = Vec::new();
    let mut approve_count: usize = 0;
    let mut reject_count: usize = 0;
    let mut invalid_count: usize = 0;

    for (idx, item) in items.iter().enumerate() {
        let appr: Approval = match serde_json::from_value(item.clone()) {
            Ok(a) => a,
            Err(_) => {
                invalid_count += 1;
                rejected_entries.push(RejectedEntry {
                    index: idx,
                    subject_id: String::new(),
                    reason: "malformed_approval".to_string(),
                });
                continue;
            }
        };

        if appr.format != FORMAT_V1 || appr.kind != "approval" || appr.alg != ALG_HYBRID_SIG {
            invalid_count += 1;
            rejected_entries.push(RejectedEntry {
                index: idx,
                subject_id: appr.subject_id,
                reason: "unsupported_approval_format".to_string(),
            });
            continue;
        }

        if appr.proposal_id != proposal.proposal_id
            || !ct_eq_str(&appr.proposal_hash, &proposal.proposal_hash)
        {
            invalid_count += 1;
            rejected_entries.push(RejectedEntry {
                index: idx,
                subject_id: appr.subject_id,
                reason: "proposal_binding_mismatch".to_string(),
            });
            continue;
        }

        let cert_res = verify_cert(&appr.cert, ca_pk, now_epoch, crl_val);
        if !cert_res.valid {
            invalid_count += 1;
            rejected_entries.push(RejectedEntry {
                index: idx,
                subject_id: if cert_res.subject_id.is_empty() {
                    appr.subject_id
                } else {
                    cert_res.subject_id
                },
                reason: cert_res.reason,
            });
            continue;
        }

        let cert: Certificate = match serde_json::from_value(appr.cert.clone()) {
            Ok(c) => c,
            Err(_) => {
                invalid_count += 1;
                rejected_entries.push(RejectedEntry {
                    index: idx,
                    subject_id: appr.subject_id,
                    reason: "malformed_cert".to_string(),
                });
                continue;
            }
        };

        if appr.subject_id != cert.subject_id || appr.cert_serial != cert.serial {
            invalid_count += 1;
            rejected_entries.push(RejectedEntry {
                index: idx,
                subject_id: cert.subject_id,
                reason: "cert_binding_mismatch".to_string(),
            });
            continue;
        }

        let tbs = approval_tbs_json(
            &appr.proposal_id,
            &appr.proposal_hash,
            &appr.decision,
            appr.signed_at_epoch,
            &appr.note,
            &appr.subject_id,
            &appr.cert_serial,
        );
        if !hybrid_verify(&cert.member_pk, APPROVAL_DOMAIN, tbs.as_bytes(), &appr.member_sig) {
            invalid_count += 1;
            rejected_entries.push(RejectedEntry {
                index: idx,
                subject_id: cert.subject_id,
                reason: "invalid_member_signature".to_string(),
            });
            continue;
        }

        let role_ok = proposal
            .allowed_roles
            .iter()
            .any(|r| r.eq_ignore_ascii_case(&cert.role));
        if !role_ok {
            invalid_count += 1;
            rejected_entries.push(RejectedEntry {
                index: idx,
                subject_id: cert.subject_id,
                reason: "role_not_allowed".to_string(),
            });
            continue;
        }

        if cert.max_amount_twd > 0 && proposal.amount_twd > cert.max_amount_twd {
            invalid_count += 1;
            rejected_entries.push(RejectedEntry {
                index: idx,
                subject_id: cert.subject_id,
                reason: "amount_limit_exceeded".to_string(),
            });
            continue;
        }

        if !seen_subjects.insert(cert.subject_id.clone()) {
            invalid_count += 1;
            rejected_entries.push(RejectedEntry {
                index: idx,
                subject_id: cert.subject_id,
                reason: "duplicate_signer".to_string(),
            });
            continue;
        }

        match appr.decision.as_str() {
            "APPROVE" => {
                approve_count += 1;
                valid_signers.push(ValidSigner {
                    subject_id: cert.subject_id,
                    display_name: cert.display_name,
                    role: cert.role,
                    dept: cert.dept,
                    serial: cert.serial,
                    decision: "APPROVE".to_string(),
                    signed_at_epoch: appr.signed_at_epoch,
                });
            }
            "REJECT" => {
                reject_count += 1;
                valid_signers.push(ValidSigner {
                    subject_id: cert.subject_id.clone(),
                    display_name: cert.display_name,
                    role: cert.role,
                    dept: cert.dept,
                    serial: cert.serial,
                    decision: "REJECT".to_string(),
                    signed_at_epoch: appr.signed_at_epoch,
                });
                rejected_entries.push(RejectedEntry {
                    index: idx,
                    subject_id: cert.subject_id,
                    reason: "explicit_reject_veto".to_string(),
                });
            }
            _ => {
                invalid_count += 1;
                rejected_entries.push(RejectedEntry {
                    index: idx,
                    subject_id: cert.subject_id,
                    reason: "invalid_decision".to_string(),
                });
            }
        }
    }

    let expired = proposal.expires_at_epoch > 0 && now_epoch > proposal.expires_at_epoch;
    let (approved, reason) = if expired {
        (false, "proposal_expired")
    } else if reject_count > 0 {
        (false, "vetoed_by_reject")
    } else if approve_count >= proposal.threshold as usize {
        (true, "approved")
    } else {
        (false, "insufficient_approvals")
    };

    ProposalVerifyResult {
        approved,
        reason: reason.to_string(),
        proposal_id: proposal.proposal_id,
        proposal_hash: proposal.proposal_hash,
        threshold: proposal.threshold,
        approve_count,
        reject_count,
        invalid_count,
        valid_signers,
        rejected_entries,
    }
}
