use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::canonical::{blake3_hex, canonical_json, ct_eq_str};
use crate::cert::{verify_cert, Certificate};
use crate::crypto::{hybrid_sign, hybrid_verify, ALG_HYBRID_SIG, FORMAT_V1};
use crate::error::{DgjError, Result};

const DIRECTIVE_DOMAIN: &str = "dgj-directive-v1";
const CERT_HASH_DOMAIN: &str = "dgj-cert-hash-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Directive {
    pub format: String,
    pub kind: String,
    pub alg: String,
    pub action: String,
    pub payload: Value,
    pub nonce: String,
    pub issued_at_epoch: i64,
    pub expires_at_epoch: i64,
    pub cert_serial: String,
    pub subject_id: String,
    pub cert_hash: String,
    pub cert: Value,
    pub member_sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectiveVerifyResult {
    pub valid: bool,
    pub reason: String,
    pub action: String,
    pub nonce: String,
    pub subject_id: String,
    pub display_name: String,
    pub role: String,
    pub dept: String,
    pub serial: String,
    pub max_amount_twd: i64,
    pub revoked: bool,
}

fn directive_tbs_json(
    action: &str,
    payload: &Value,
    nonce: &str,
    issued_at_epoch: i64,
    expires_at_epoch: i64,
    cert_serial: &str,
    subject_id: &str,
    cert_hash: &str,
) -> String {
    let tbs = json!({
        "format": FORMAT_V1,
        "kind": "directive",
        "alg": ALG_HYBRID_SIG,
        "action": action,
        "payload": payload,
        "nonce": nonce,
        "issued_at_epoch": issued_at_epoch,
        "expires_at_epoch": expires_at_epoch,
        "cert_serial": cert_serial,
        "subject_id": subject_id,
        "cert_hash": cert_hash,
    });
    canonical_json(&tbs)
}

pub fn sign_directive(
    member_sk: &str,
    cert_val: &Value,
    action: &str,
    payload: &Value,
    nonce: &str,
    issued_at_epoch: i64,
    expires_at_epoch: i64,
) -> Result<Directive> {
    if action.trim().is_empty() {
        return Err(DgjError::InvalidParameter("action must not be empty".into()));
    }
    if nonce.trim().is_empty() {
        return Err(DgjError::InvalidParameter("nonce must not be empty".into()));
    }
    if expires_at_epoch < issued_at_epoch {
        return Err(DgjError::InvalidParameter(
            "expires_at_epoch must be >= issued_at_epoch".into(),
        ));
    }
    let cert: Certificate = serde_json::from_value(cert_val.clone())
        .map_err(|e| DgjError::InvalidJson(format!("invalid cert json: {e}")))?;

    let cert_canon = canonical_json(cert_val);
    let cert_hash = blake3_hex(CERT_HASH_DOMAIN, cert_canon.as_bytes());
    let tbs = directive_tbs_json(
        action,
        payload,
        nonce,
        issued_at_epoch,
        expires_at_epoch,
        &cert.serial,
        &cert.subject_id,
        &cert_hash,
    );
    let member_sig = hybrid_sign(member_sk, DIRECTIVE_DOMAIN, tbs.as_bytes())?;

    Ok(Directive {
        format: FORMAT_V1.to_string(),
        kind: "directive".to_string(),
        alg: ALG_HYBRID_SIG.to_string(),
        action: action.to_string(),
        payload: payload.clone(),
        nonce: nonce.to_string(),
        issued_at_epoch,
        expires_at_epoch,
        cert_serial: cert.serial,
        subject_id: cert.subject_id,
        cert_hash,
        cert: cert_val.clone(),
        member_sig,
    })
}

pub fn verify_directive(
    directive_val: &Value,
    ca_pk: &str,
    now_epoch: i64,
    crl_val: Option<&Value>,
    required_role: &str,
) -> DirectiveVerifyResult {
    let invalid = |reason: &str| DirectiveVerifyResult {
        valid: false,
        reason: reason.to_string(),
        action: String::new(),
        nonce: String::new(),
        subject_id: String::new(),
        display_name: String::new(),
        role: String::new(),
        dept: String::new(),
        serial: String::new(),
        max_amount_twd: 0,
        revoked: false,
    };

    let dir: Directive = match serde_json::from_value(directive_val.clone()) {
        Ok(d) => d,
        Err(_) => return invalid("malformed_directive"),
    };

    if dir.format != FORMAT_V1 || dir.kind != "directive" || dir.alg != ALG_HYBRID_SIG {
        return invalid("unsupported_directive_format");
    }

    let cert_res = verify_cert(&dir.cert, ca_pk, now_epoch, crl_val);
    let make_res = |valid: bool, reason: &str| DirectiveVerifyResult {
        valid,
        reason: reason.to_string(),
        action: dir.action.clone(),
        nonce: dir.nonce.clone(),
        subject_id: cert_res.subject_id.clone(),
        display_name: cert_res.display_name.clone(),
        role: cert_res.role.clone(),
        dept: cert_res.dept.clone(),
        serial: cert_res.serial.clone(),
        max_amount_twd: cert_res.max_amount_twd,
        revoked: cert_res.revoked,
    };

    if !cert_res.valid {
        return make_res(false, &cert_res.reason);
    }

    let cert: Certificate = match serde_json::from_value(dir.cert.clone()) {
        Ok(c) => c,
        Err(_) => return make_res(false, "malformed_cert"),
    };

    let expected_cert_hash = blake3_hex(CERT_HASH_DOMAIN, canonical_json(&dir.cert).as_bytes());
    if !ct_eq_str(&dir.cert_hash, &expected_cert_hash)
        || dir.cert_serial != cert.serial
        || dir.subject_id != cert.subject_id
    {
        return make_res(false, "cert_binding_mismatch");
    }

    let tbs = directive_tbs_json(
        &dir.action,
        &dir.payload,
        &dir.nonce,
        dir.issued_at_epoch,
        dir.expires_at_epoch,
        &dir.cert_serial,
        &dir.subject_id,
        &dir.cert_hash,
    );

    if !hybrid_verify(&cert.member_pk, DIRECTIVE_DOMAIN, tbs.as_bytes(), &dir.member_sig) {
        return make_res(false, "invalid_member_signature");
    }

    if now_epoch < dir.issued_at_epoch {
        return make_res(false, "directive_not_yet_valid");
    }
    if now_epoch > dir.expires_at_epoch {
        return make_res(false, "directive_expired");
    }

    let req = required_role.trim();
    if !req.is_empty() && !cert.role.eq_ignore_ascii_case(req) {
        return make_res(false, "role_mismatch");
    }

    make_res(true, "ok")
}
