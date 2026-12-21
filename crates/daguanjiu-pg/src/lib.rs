use daguanjiu_core::{
    audit::{audit_link, audit_verify, AuditEntry},
    cert::{ca_keygen, issue_cert, member_keygen, revoke_list_sign, verify_cert},
    directive::{sign_directive, verify_directive},
    info_json,
    multisig::{proposal_create, proposal_sign, proposal_verify},
    VERSION,
};
use pgrx::prelude::*;
use pgrx::JsonB;

::pgrx::pg_module_magic!();

#[pg_extern(immutable, parallel_safe)]
fn dgj_version() -> &'static str {
    VERSION
}

#[pg_extern(immutable, parallel_safe)]
fn dgj_info() -> JsonB {
    JsonB(info_json())
}

#[pg_extern(parallel_safe)]
fn dgj_ca_keygen(org: &str, kid: default!(&str, "'root-v1'")) -> JsonB {
    let kp = ca_keygen(org, kid).unwrap_or_else(|e| error!("dgj_ca_keygen: {}", e));
    JsonB(serde_json::to_value(kp).unwrap_or_else(|e| error!("dgj_ca_keygen serialization: {}", e)))
}

#[pg_extern(parallel_safe)]
fn dgj_member_keygen(
    subject_id: &str,
    display_name: &str,
    role: &str,
    dept: &str,
    kid: default!(&str, "'mem-v1'"),
) -> JsonB {
    let kp = member_keygen(subject_id, display_name, role, dept, kid)
        .unwrap_or_else(|e| error!("dgj_member_keygen: {}", e));
    JsonB(
        serde_json::to_value(kp)
            .unwrap_or_else(|e| error!("dgj_member_keygen serialization: {}", e)),
    )
}

#[allow(clippy::too_many_arguments)]
#[pg_extern(parallel_safe)]
fn dgj_issue_cert(
    ca_sk: &str,
    ca_org: &str,
    subject_id: &str,
    display_name: &str,
    role: &str,
    dept: &str,
    member_pk: &str,
    max_amount_twd: default!(i64, 0),
    valid_from_epoch: default!(i64, 0),
    valid_until_epoch: default!(i64, 0),
    serial: default!(&str, "''"),
) -> JsonB {
    let cert = issue_cert(
        ca_sk,
        ca_org,
        subject_id,
        display_name,
        role,
        dept,
        member_pk,
        max_amount_twd,
        valid_from_epoch,
        valid_until_epoch,
        serial,
    )
    .unwrap_or_else(|e| error!("dgj_issue_cert: {}", e));
    JsonB(
        serde_json::to_value(cert)
            .unwrap_or_else(|e| error!("dgj_issue_cert serialization: {}", e)),
    )
}

#[pg_extern(immutable, parallel_safe)]
fn dgj_verify_cert(
    cert: JsonB,
    ca_pk: &str,
    now_epoch: i64,
    crl: default!(JsonB, "'null'::jsonb"),
) -> JsonB {
    let crl_opt = if crl.0.is_null() { None } else { Some(&crl.0) };
    let res = verify_cert(&cert.0, ca_pk, now_epoch, crl_opt);
    JsonB(
        serde_json::to_value(res)
            .unwrap_or_else(|e| error!("dgj_verify_cert serialization: {}", e)),
    )
}

#[pg_extern(parallel_safe)]
fn dgj_revoke_list_sign(
    ca_sk: &str,
    ca_org: &str,
    revoked_serials: JsonB,
    issued_at_epoch: i64,
    version_num: default!(i32, 1),
) -> JsonB {
    let serials: Vec<String> = serde_json::from_value(revoked_serials.0)
        .unwrap_or_else(|e| error!("dgj_revoke_list_sign: revoked_serials must be json array of strings: {}", e));
    let crl = revoke_list_sign(ca_sk, ca_org, serials, issued_at_epoch, version_num)
        .unwrap_or_else(|e| error!("dgj_revoke_list_sign: {}", e));
    JsonB(
        serde_json::to_value(crl)
            .unwrap_or_else(|e| error!("dgj_revoke_list_sign serialization: {}", e)),
    )
}

#[pg_extern(parallel_safe)]
fn dgj_sign_directive(
    member_sk: &str,
    cert: JsonB,
    action: &str,
    payload: JsonB,
    nonce: &str,
    issued_at_epoch: i64,
    expires_at_epoch: i64,
) -> JsonB {
    let dir = sign_directive(
        member_sk,
        &cert.0,
        action,
        &payload.0,
        nonce,
        issued_at_epoch,
        expires_at_epoch,
    )
    .unwrap_or_else(|e| error!("dgj_sign_directive: {}", e));
    JsonB(
        serde_json::to_value(dir)
            .unwrap_or_else(|e| error!("dgj_sign_directive serialization: {}", e)),
    )
}

#[pg_extern(immutable, parallel_safe)]
fn dgj_verify_directive(
    directive: JsonB,
    ca_pk: &str,
    now_epoch: i64,
    crl: default!(JsonB, "'null'::jsonb"),
    required_role: default!(&str, "''"),
) -> JsonB {
    let crl_opt = if crl.0.is_null() { None } else { Some(&crl.0) };
    let res = verify_directive(&directive.0, ca_pk, now_epoch, crl_opt, required_role);
    JsonB(
        serde_json::to_value(res)
            .unwrap_or_else(|e| error!("dgj_verify_directive serialization: {}", e)),
    )
}

#[allow(clippy::too_many_arguments)]
#[pg_extern(immutable, parallel_safe)]
fn dgj_proposal_create(
    proposal_id: &str,
    action: &str,
    payload: JsonB,
    threshold: i32,
    allowed_roles: JsonB,
    amount_twd: default!(i64, 0),
    created_at_epoch: default!(i64, 0),
    expires_at_epoch: default!(i64, 0),
) -> JsonB {
    let roles: Vec<String> = serde_json::from_value(allowed_roles.0)
        .unwrap_or_else(|e| error!("dgj_proposal_create: allowed_roles must be json array of strings: {}", e));
    let prop = proposal_create(
        proposal_id,
        action,
        &payload.0,
        threshold,
        roles,
        amount_twd,
        created_at_epoch,
        expires_at_epoch,
    )
    .unwrap_or_else(|e| error!("dgj_proposal_create: {}", e));
    JsonB(
        serde_json::to_value(prop)
            .unwrap_or_else(|e| error!("dgj_proposal_create serialization: {}", e)),
    )
}

#[pg_extern(parallel_safe)]
fn dgj_proposal_sign(
    proposal: JsonB,
    member_sk: &str,
    cert: JsonB,
    decision: default!(&str, "'APPROVE'"),
    signed_at_epoch: default!(i64, 0),
    note: default!(&str, "''"),
) -> JsonB {
    let appr = proposal_sign(&proposal.0, member_sk, &cert.0, decision, signed_at_epoch, note)
        .unwrap_or_else(|e| error!("dgj_proposal_sign: {}", e));
    JsonB(
        serde_json::to_value(appr)
            .unwrap_or_else(|e| error!("dgj_proposal_sign serialization: {}", e)),
    )
}

#[pg_extern(immutable, parallel_safe)]
fn dgj_proposal_verify(
    proposal: JsonB,
    approvals: JsonB,
    ca_pk: &str,
    now_epoch: i64,
    crl: default!(JsonB, "'null'::jsonb"),
) -> JsonB {
    let crl_opt = if crl.0.is_null() { None } else { Some(&crl.0) };
    let res = proposal_verify(&proposal.0, &approvals.0, ca_pk, now_epoch, crl_opt);
    JsonB(
        serde_json::to_value(res)
            .unwrap_or_else(|e| error!("dgj_proposal_verify serialization: {}", e)),
    )
}

#[pg_extern(immutable, parallel_safe)]
fn dgj_audit_link(
    prev_hash: &str,
    record: JsonB,
    context: default!(&str, "'dgj-audit-v1'"),
) -> String {
    audit_link(prev_hash, &record.0, context)
}

#[pg_extern(immutable, parallel_safe)]
fn dgj_audit_verify(
    entries: JsonB,
    context: default!(&str, "'dgj-audit-v1'"),
) -> JsonB {
    let parsed: Vec<AuditEntry> = serde_json::from_value(entries.0)
        .unwrap_or_else(|e| error!("dgj_audit_verify: entries must be json array of audit objects: {}", e));
    let res = audit_verify(&parsed, context);
    JsonB(
        serde_json::to_value(res)
            .unwrap_or_else(|e| error!("dgj_audit_verify serialization: {}", e)),
    )
}
