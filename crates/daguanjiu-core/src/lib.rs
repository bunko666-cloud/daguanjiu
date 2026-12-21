pub mod audit;
pub mod canonical;
pub mod cert;
pub mod crypto;
pub mod directive;
pub mod error;
pub mod multisig;

use serde_json::{json, Value};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn info_json() -> Value {
    json!({
        "name": "daguanjiu",
        "chinese_name": "大冠鷲",
        "english_name": "Crested Serpent Eagle",
        "version": VERSION,
        "format": crypto::FORMAT_V1,
        "signature_alg": crypto::ALG_HYBRID_SIG,
        "audit_hash": "blake3",
        "pure_rust": true,
        "openssl_dependency": false,
        "xmpp_ready": true,
        "capabilities": [
            "hybrid_pqc_enterprise_ca",
            "signed_crl_revocation",
            "anti_impersonation_directives",
            "m_of_n_multisig_approvals",
            "blake3_audit_hash_chain"
        ]
    })
}

#[cfg(test)]
mod tests {
    use crate::audit::{audit_link, audit_verify, AuditEntry};
    use crate::cert::{ca_keygen, issue_cert, member_keygen, revoke_list_sign, verify_cert};
    use crate::crypto::{decode_b64, encode_b64};
    use crate::directive::{sign_directive, verify_directive};
    use crate::multisig::{proposal_create, proposal_sign, proposal_verify};
    use serde_json::{json, to_value};

    const NOW: i64 = 1_798_000_000;

    #[test]
    fn fake_ceo_impersonation_is_rejected() {
        let real_ca = ca_keygen("Seabreeze Holdings", "root-v1").unwrap();
        let fake_ca = ca_keygen("Seabreeze Holdings", "fake-root").unwrap();
        let attacker = member_keygen("emp-fake", "董事長", "CEO", "Executive", "att-v1").unwrap();

        let forged_cert = issue_cert(
            &fake_ca.sk,
            "Seabreeze Holdings",
            "emp-fake",
            "董事長",
            "CEO",
            "Executive",
            &attacker.pk,
            50_000_000,
            NOW - 3600,
            NOW + 86400,
            "ser-fake-ceo",
        )
        .unwrap();
        let forged_cert_val = to_value(&forged_cert).unwrap();

        // Direct cert check fails against real CA
        let cert_res = verify_cert(&forged_cert_val, &real_ca.pk, NOW, None);
        assert!(!cert_res.valid);
        assert_eq!(cert_res.reason, "invalid_ca_signature");

        // Directive signed by fake CEO also rejected
        let dir = sign_directive(
            &attacker.sk,
            &forged_cert_val,
            "WIRE_ACCOUNT_CHANGE",
            &json!({"vendor": "JP-Logistics", "new_iban": "FAKE-9999"}),
            "nonce-scam-01",
            NOW - 60,
            NOW + 600,
        )
        .unwrap();
        let dir_res = verify_directive(&to_value(&dir).unwrap(), &real_ca.pk, NOW, None, "CEO");
        assert!(!dir_res.valid);
        assert_eq!(dir_res.reason, "invalid_ca_signature");
    }

    #[test]
    fn revoked_ex_employee_is_rejected_by_crl() {
        let ca = ca_keygen("Seabreeze Holdings", "root-v1").unwrap();
        let ex_emp = member_keygen("emp-009", "林前經理", "CONTROLLER", "Finance", "m9").unwrap();
        let cert = issue_cert(
            &ca.sk,
            "Seabreeze Holdings",
            "emp-009",
            "林前經理",
            "CONTROLLER",
            "Finance",
            &ex_emp.pk,
            20_000_000,
            NOW - 86400,
            NOW + 86400,
            "ser-emp-009",
        )
        .unwrap();
        let cert_val = to_value(&cert).unwrap();

        assert!(verify_cert(&cert_val, &ca.pk, NOW, None).valid);

        let crl = revoke_list_sign(&ca.sk, "Seabreeze Holdings", vec!["ser-emp-009".into()], NOW, 1)
            .unwrap();
        let crl_val = to_value(&crl).unwrap();

        let res = verify_cert(&cert_val, &ca.pk, NOW, Some(&crl_val));
        assert!(!res.valid);
        assert!(res.revoked);
        assert_eq!(res.reason, "cert_revoked");

        let dir = sign_directive(
            &ex_emp.sk,
            &cert_val,
            "TREASURY_RELEASE",
            &json!({"amount_twd": 5000000}),
            "nonce-ex-01",
            NOW - 10,
            NOW + 300,
        )
        .unwrap();
        let dir_res = verify_directive(&to_value(&dir).unwrap(), &ca.pk, NOW, Some(&crl_val), "");
        assert!(!dir_res.valid);
        assert!(dir_res.revoked);
        assert_eq!(dir_res.reason, "cert_revoked");
    }

    #[test]
    fn multisig_dedup_role_and_amount_limit_enforced() {
        let ca = ca_keygen("Seabreeze Holdings", "root-v1").unwrap();
        let cfo = member_keygen("emp-cfo", "淑芬", "CFO", "Finance", "cfo-1").unwrap();
        let ceo = member_keygen("emp-ceo", "啟文", "CEO", "Executive", "ceo-1").unwrap();
        let mgr = member_keygen("emp-mgr", "阿豪", "MANAGER", "Ops", "mgr-1").unwrap();
        let jr_ctrl = member_keygen("emp-jr", "小陳", "CONTROLLER", "Finance", "jr-1").unwrap();

        let cfo_cert = to_value(
            issue_cert(
                &ca.sk, "Seabreeze Holdings", "emp-cfo", "淑芬", "CFO", "Finance", &cfo.pk,
                50_000_000, NOW - 3600, NOW + 86400, "ser-cfo",
            )
            .unwrap(),
        )
        .unwrap();
        let ceo_cert = to_value(
            issue_cert(
                &ca.sk, "Seabreeze Holdings", "emp-ceo", "啟文", "CEO", "Executive", &ceo.pk,
                100_000_000, NOW - 3600, NOW + 86400, "ser-ceo",
            )
            .unwrap(),
        )
        .unwrap();
        let mgr_cert = to_value(
            issue_cert(
                &ca.sk, "Seabreeze Holdings", "emp-mgr", "阿豪", "MANAGER", "Ops", &mgr.pk,
                500_000, NOW - 3600, NOW + 86400, "ser-mgr",
            )
            .unwrap(),
        )
        .unwrap();
        let jr_cert = to_value(
            issue_cert(
                &ca.sk, "Seabreeze Holdings", "emp-jr", "小陳", "CONTROLLER", "Finance", &jr_ctrl.pk,
                500_000, NOW - 3600, NOW + 86400, "ser-jr",
            )
            .unwrap(),
        )
        .unwrap();

        let prop = proposal_create(
            "PROP-2026-088",
            "WIRE_ACCOUNT_CHANGE",
            &json!({"beneficiary": "Tokyo-Sub-Ltd", "bank": "MUFG", "acct": "0012-8899"}),
            2,
            vec!["CEO".into(), "CFO".into(), "CONTROLLER".into()],
            12_000_000,
            NOW - 120,
            NOW + 3600,
        )
        .unwrap();
        let prop_val = to_value(&prop).unwrap();

        // Duplicate CFO + disallowed role MANAGER + under-limit CONTROLLER => only 1 valid!
        let cfo_a1 = to_value(proposal_sign(&prop_val, &cfo.sk, &cfo_cert, "APPROVE", NOW, "ok 1").unwrap()).unwrap();
        let cfo_a2 = to_value(proposal_sign(&prop_val, &cfo.sk, &cfo_cert, "APPROVE", NOW + 1, "ok 2").unwrap()).unwrap();
        let mgr_a = to_value(proposal_sign(&prop_val, &mgr.sk, &mgr_cert, "APPROVE", NOW, "mgr ok").unwrap()).unwrap();
        let jr_a = to_value(proposal_sign(&prop_val, &jr_ctrl.sk, &jr_cert, "APPROVE", NOW, "jr ok").unwrap()).unwrap();

        let res1 = proposal_verify(
            &prop_val,
            &json!([cfo_a1.clone(), cfo_a2, mgr_a, jr_a]),
            &ca.pk,
            NOW,
            None,
        );
        assert!(!res1.approved);
        assert_eq!(res1.approve_count, 1);
        assert_eq!(res1.invalid_count, 3);
        assert_eq!(res1.rejected_entries[0].reason, "duplicate_signer");
        assert_eq!(res1.rejected_entries[1].reason, "role_not_allowed");
        assert_eq!(res1.rejected_entries[2].reason, "amount_limit_exceeded");

        // Now CFO + CEO => 2-of-3 approved!
        let ceo_a = to_value(proposal_sign(&prop_val, &ceo.sk, &ceo_cert, "APPROVE", NOW + 5, "ceo ok").unwrap()).unwrap();
        let res2 = proposal_verify(&prop_val, &json!([cfo_a1, ceo_a]), &ca.pk, NOW, None);
        assert!(res2.approved);
        assert_eq!(res2.approve_count, 2);
        assert_eq!(res2.reason, "approved");
    }

    #[test]
    fn tampering_either_ed25519_or_mldsa65_half_fails_verification() {
        let ca = ca_keygen("Seabreeze Holdings", "root-v1").unwrap();
        let cfo = member_keygen("emp-cfo", "淑芬", "CFO", "Finance", "cfo-1").unwrap();
        let cert = issue_cert(
            &ca.sk, "Seabreeze Holdings", "emp-cfo", "淑芬", "CFO", "Finance", &cfo.pk,
            50_000_000, NOW - 3600, NOW + 86400, "ser-cfo",
        )
        .unwrap();

        // Flip 1 byte in Ed25519 half (byte offset 6 + 10 = 16)
        let mut raw_sig = decode_b64(&cert.ca_sig).unwrap();
        let mut ed_tampered = raw_sig.clone();
        ed_tampered[16] ^= 0x01;
        let mut cert_ed_bad = cert.clone();
        cert_ed_bad.ca_sig = encode_b64(&ed_tampered);
        assert!(!verify_cert(&to_value(&cert_ed_bad).unwrap(), &ca.pk, NOW, None).valid);

        // Flip 1 byte in ML-DSA-65 half (byte offset 6 + 64 + 100 = 170)
        raw_sig[170] ^= 0x80;
        let mut cert_ml_bad = cert;
        cert_ml_bad.ca_sig = encode_b64(&raw_sig);
        assert!(!verify_cert(&to_value(&cert_ml_bad).unwrap(), &ca.pk, NOW, None).valid);
    }

    #[test]
    fn blake3_audit_chain_detects_tampering() {
        let r1 = json!({"event": "CERT_ISSUED", "serial": "ser-cfo"});
        let h1 = audit_link("GENESIS", &r1, "dgj-audit-v1");
        let r2 = json!({"event": "PROPOSAL_APPROVED", "proposal_id": "PROP-2026-088"});
        let h2 = audit_link(&h1, &r2, "dgj-audit-v1");

        let entries = vec![
            AuditEntry { prev_hash: "GENESIS".into(), record: r1, hash: h1.clone() },
            AuditEntry { prev_hash: h1.clone(), record: r2.clone(), hash: h2.clone() },
        ];
        let ok = audit_verify(&entries, "dgj-audit-v1");
        assert!(ok.valid);
        assert_eq!(ok.count, 2);

        let tampered = vec![
            entries[0].clone(),
            AuditEntry {
                prev_hash: h1,
                record: json!({"event": "PROPOSAL_APPROVED", "proposal_id": "PROP-2026-999"}),
                hash: h2,
            },
        ];
        let bad = audit_verify(&tampered, "dgj-audit-v1");
        assert!(!bad.valid);
        assert_eq!(bad.first_broken_index, Some(1));
    }
}
