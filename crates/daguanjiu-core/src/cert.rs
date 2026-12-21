use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::canonical::canonical_json;
use crate::crypto::{
    hybrid_keygen, hybrid_sign, hybrid_verify, random_serial, validate_pk, ALG_HYBRID_SIG,
    FORMAT_V1,
};
use crate::error::{DgjError, Result};

const CERT_DOMAIN: &str = "dgj-cert-v1";
const CRL_DOMAIN: &str = "dgj-crl-v1";
const DEFAULT_FAR_FUTURE_EPOCH: i64 = 4_102_444_800; // 2100-01-01T00:00:00Z

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaKeypair {
    pub format: String,
    pub kind: String,
    pub org: String,
    pub kid: String,
    pub alg: String,
    pub pk: String,
    pub sk: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberKeypair {
    pub format: String,
    pub kind: String,
    pub subject_id: String,
    pub display_name: String,
    pub role: String,
    pub dept: String,
    pub kid: String,
    pub alg: String,
    pub pk: String,
    pub sk: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Certificate {
    pub format: String,
    pub kind: String,
    pub alg: String,
    pub ca_org: String,
    pub serial: String,
    pub subject_id: String,
    pub display_name: String,
    pub role: String,
    pub dept: String,
    pub member_pk: String,
    pub max_amount_twd: i64,
    pub valid_from_epoch: i64,
    pub valid_until_epoch: i64,
    pub ca_sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Crl {
    pub format: String,
    pub kind: String,
    pub alg: String,
    pub ca_org: String,
    pub version_num: i32,
    pub issued_at_epoch: i64,
    pub revoked_serials: Vec<String>,
    pub ca_sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertVerifyResult {
    pub valid: bool,
    pub reason: String,
    pub subject_id: String,
    pub display_name: String,
    pub role: String,
    pub dept: String,
    pub max_amount_twd: i64,
    pub serial: String,
    pub revoked: bool,
}

pub fn ca_keygen(org: &str, kid: &str) -> Result<CaKeypair> {
    if org.trim().is_empty() {
        return Err(DgjError::InvalidParameter("org must not be empty".into()));
    }
    if kid.trim().is_empty() || kid.len() > 255 {
        return Err(DgjError::InvalidParameter(
            "kid length must be 1..=255".into(),
        ));
    }
    let (pk, sk) = hybrid_keygen()?;
    Ok(CaKeypair {
        format: FORMAT_V1.to_string(),
        kind: "ca_keypair".to_string(),
        org: org.to_string(),
        kid: kid.to_string(),
        alg: ALG_HYBRID_SIG.to_string(),
        pk,
        sk,
    })
}

pub fn member_keygen(
    subject_id: &str,
    display_name: &str,
    role: &str,
    dept: &str,
    kid: &str,
) -> Result<MemberKeypair> {
    if subject_id.trim().is_empty() {
        return Err(DgjError::InvalidParameter(
            "subject_id must not be empty".into(),
        ));
    }
    if display_name.trim().is_empty() {
        return Err(DgjError::InvalidParameter(
            "display_name must not be empty".into(),
        ));
    }
    if role.trim().is_empty() {
        return Err(DgjError::InvalidParameter("role must not be empty".into()));
    }
    if kid.trim().is_empty() || kid.len() > 255 {
        return Err(DgjError::InvalidParameter(
            "kid length must be 1..=255".into(),
        ));
    }
    let (pk, sk) = hybrid_keygen()?;
    Ok(MemberKeypair {
        format: FORMAT_V1.to_string(),
        kind: "member_keypair".to_string(),
        subject_id: subject_id.to_string(),
        display_name: display_name.to_string(),
        role: role.to_string(),
        dept: dept.to_string(),
        kid: kid.to_string(),
        alg: ALG_HYBRID_SIG.to_string(),
        pk,
        sk,
    })
}

fn cert_tbs_json(
    ca_org: &str,
    serial: &str,
    subject_id: &str,
    display_name: &str,
    role: &str,
    dept: &str,
    member_pk: &str,
    max_amount_twd: i64,
    valid_from_epoch: i64,
    valid_until_epoch: i64,
) -> String {
    let tbs = json!({
        "format": FORMAT_V1,
        "kind": "cert",
        "alg": ALG_HYBRID_SIG,
        "ca_org": ca_org,
        "serial": serial,
        "subject_id": subject_id,
        "display_name": display_name,
        "role": role,
        "dept": dept,
        "member_pk": member_pk,
        "max_amount_twd": max_amount_twd,
        "valid_from_epoch": valid_from_epoch,
        "valid_until_epoch": valid_until_epoch,
    });
    canonical_json(&tbs)
}

#[allow(clippy::too_many_arguments)]
pub fn issue_cert(
    ca_sk: &str,
    ca_org: &str,
    subject_id: &str,
    display_name: &str,
    role: &str,
    dept: &str,
    member_pk: &str,
    max_amount_twd: i64,
    valid_from_epoch: i64,
    valid_until_epoch: i64,
    serial: &str,
) -> Result<Certificate> {
    if ca_org.trim().is_empty() || subject_id.trim().is_empty() || role.trim().is_empty() {
        return Err(DgjError::InvalidParameter(
            "ca_org, subject_id, and role must not be empty".into(),
        ));
    }
    if max_amount_twd < 0 {
        return Err(DgjError::InvalidParameter(
            "max_amount_twd must be non-negative".into(),
        ));
    }
    validate_pk(member_pk)?;

    let effective_until = if valid_until_epoch == 0 {
        if valid_from_epoch > 0 {
            valid_from_epoch.saturating_add(365 * 86_400)
        } else {
            DEFAULT_FAR_FUTURE_EPOCH
        }
    } else {
        valid_until_epoch
    };

    if effective_until < valid_from_epoch {
        return Err(DgjError::InvalidParameter(
            "valid_until_epoch must be >= valid_from_epoch".into(),
        ));
    }

    let effective_serial = if serial.trim().is_empty() {
        random_serial()
    } else {
        serial.trim().to_string()
    };

    let tbs = cert_tbs_json(
        ca_org,
        &effective_serial,
        subject_id,
        display_name,
        role,
        dept,
        member_pk,
        max_amount_twd,
        valid_from_epoch,
        effective_until,
    );
    let ca_sig = hybrid_sign(ca_sk, CERT_DOMAIN, tbs.as_bytes())?;

    Ok(Certificate {
        format: FORMAT_V1.to_string(),
        kind: "cert".to_string(),
        alg: ALG_HYBRID_SIG.to_string(),
        ca_org: ca_org.to_string(),
        serial: effective_serial,
        subject_id: subject_id.to_string(),
        display_name: display_name.to_string(),
        role: role.to_string(),
        dept: dept.to_string(),
        member_pk: member_pk.to_string(),
        max_amount_twd,
        valid_from_epoch,
        valid_until_epoch: effective_until,
        ca_sig,
    })
}

fn crl_tbs_json(
    ca_org: &str,
    version_num: i32,
    issued_at_epoch: i64,
    revoked_serials: &[String],
) -> String {
    let tbs = json!({
        "format": FORMAT_V1,
        "kind": "crl",
        "alg": ALG_HYBRID_SIG,
        "ca_org": ca_org,
        "version_num": version_num,
        "issued_at_epoch": issued_at_epoch,
        "revoked_serials": revoked_serials,
    });
    canonical_json(&tbs)
}

pub fn revoke_list_sign(
    ca_sk: &str,
    ca_org: &str,
    mut revoked_serials: Vec<String>,
    issued_at_epoch: i64,
    version_num: i32,
) -> Result<Crl> {
    if ca_org.trim().is_empty() {
        return Err(DgjError::InvalidParameter("ca_org must not be empty".into()));
    }
    if version_num <= 0 {
        return Err(DgjError::InvalidParameter(
            "version_num must be positive".into(),
        ));
    }
    revoked_serials.sort();
    revoked_serials.dedup();
    let tbs = crl_tbs_json(ca_org, version_num, issued_at_epoch, &revoked_serials);
    let ca_sig = hybrid_sign(ca_sk, CRL_DOMAIN, tbs.as_bytes())?;
    Ok(Crl {
        format: FORMAT_V1.to_string(),
        kind: "crl".to_string(),
        alg: ALG_HYBRID_SIG.to_string(),
        ca_org: ca_org.to_string(),
        version_num,
        issued_at_epoch,
        revoked_serials,
        ca_sig,
    })
}

pub fn verify_cert(
    cert_val: &Value,
    ca_pk: &str,
    now_epoch: i64,
    crl_val: Option<&Value>,
) -> CertVerifyResult {
    let invalid = |reason: &str| CertVerifyResult {
        valid: false,
        reason: reason.to_string(),
        subject_id: String::new(),
        display_name: String::new(),
        role: String::new(),
        dept: String::new(),
        max_amount_twd: 0,
        serial: String::new(),
        revoked: false,
    };

    let cert: Certificate = match serde_json::from_value(cert_val.clone()) {
        Ok(c) => c,
        Err(_) => return invalid("malformed_cert"),
    };

    let make_res = |valid: bool, reason: &str, revoked: bool| CertVerifyResult {
        valid,
        reason: reason.to_string(),
        subject_id: cert.subject_id.clone(),
        display_name: cert.display_name.clone(),
        role: cert.role.clone(),
        dept: cert.dept.clone(),
        max_amount_twd: cert.max_amount_twd,
        serial: cert.serial.clone(),
        revoked,
    };

    if cert.format != FORMAT_V1 || cert.kind != "cert" || cert.alg != ALG_HYBRID_SIG {
        return make_res(false, "unsupported_cert_format", false);
    }

    let tbs = cert_tbs_json(
        &cert.ca_org,
        &cert.serial,
        &cert.subject_id,
        &cert.display_name,
        &cert.role,
        &cert.dept,
        &cert.member_pk,
        cert.max_amount_twd,
        cert.valid_from_epoch,
        cert.valid_until_epoch,
    );

    if !hybrid_verify(ca_pk, CERT_DOMAIN, tbs.as_bytes(), &cert.ca_sig) {
        return make_res(false, "invalid_ca_signature", false);
    }

    if now_epoch < cert.valid_from_epoch {
        return make_res(false, "cert_not_yet_valid", false);
    }
    if now_epoch > cert.valid_until_epoch {
        return make_res(false, "cert_expired", false);
    }

    if let Some(crl_json) = crl_val {
        if !crl_json.is_null() {
            let crl: Crl = match serde_json::from_value(crl_json.clone()) {
                Ok(c) => c,
                Err(_) => return make_res(false, "malformed_crl", false),
            };
            if crl.format != FORMAT_V1 || crl.kind != "crl" || crl.alg != ALG_HYBRID_SIG {
                return make_res(false, "unsupported_crl_format", false);
            }
            let crl_tbs = crl_tbs_json(
                &crl.ca_org,
                crl.version_num,
                crl.issued_at_epoch,
                &crl.revoked_serials,
            );
            if !hybrid_verify(ca_pk, CRL_DOMAIN, crl_tbs.as_bytes(), &crl.ca_sig) {
                return make_res(false, "invalid_crl_signature", false);
            }
            if crl
                .revoked_serials
                .iter()
                .any(|entry| entry == &cert.serial || entry == &cert.subject_id)
            {
                return make_res(false, "cert_revoked", true);
            }
        }
    }

    make_res(true, "ok", false)
}
