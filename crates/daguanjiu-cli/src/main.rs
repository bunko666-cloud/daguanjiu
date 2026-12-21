mod tui;

use std::fs;
use std::time::Instant;

use clap::{Parser, Subcommand};
use daguanjiu_core::cert::{ca_keygen, issue_cert, member_keygen, revoke_list_sign, verify_cert};
use daguanjiu_core::directive::{sign_directive, verify_directive};
use daguanjiu_core::info_json;
use daguanjiu_core::multisig::{proposal_create, proposal_sign, proposal_verify};
use serde_json::{json, to_value, Value};

#[derive(Parser)]
#[command(
    name = "daguanjiu",
    version,
    about = "Crested Serpent Eagle (daguanjiu) — Hybrid PQC Enterprise Identity Trust Chain, Anti-Impersonation Directives, M-of-N Multi-Sig Approvals, and TUI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Print extension and cryptographic suite metadata
    Info,
    /// Generate a Hybrid PQC (Ed25519 + ML-DSA-65) enterprise Root CA keypair
    CaInit {
        #[arg(long)]
        org: String,
        #[arg(long, default_value = "root-v1")]
        kid: String,
    },
    /// Generate a member keypair or issue a CA-signed identity certificate
    IssueCert {
        #[arg(long)]
        ca_sk: String,
        #[arg(long)]
        ca_org: String,
        #[arg(long)]
        subject_id: String,
        #[arg(long)]
        display_name: String,
        #[arg(long)]
        role: String,
        #[arg(long, default_value = "General")]
        dept: String,
        #[arg(long)]
        member_pk: Option<String>,
        #[arg(long, default_value_t = 0)]
        max_amount_twd: i64,
        #[arg(long, default_value_t = 0)]
        valid_from_epoch: i64,
        #[arg(long, default_value_t = 0)]
        valid_until_epoch: i64,
        #[arg(long, default_value = "")]
        serial: String,
    },
    /// Verify a certificate JSON against CA public key and optional CRL JSON
    VerifyCert {
        #[arg(long)]
        cert_json: String,
        #[arg(long)]
        ca_pk: String,
        #[arg(long)]
        now_epoch: i64,
        #[arg(long)]
        crl_json: Option<String>,
    },
    /// Sign a versioned Certificate Revocation List (CRL)
    Revoke {
        #[arg(long)]
        ca_sk: String,
        #[arg(long)]
        ca_org: String,
        #[arg(long, value_delimiter = ',')]
        serials: Vec<String>,
        #[arg(long)]
        issued_at_epoch: i64,
        #[arg(long, default_value_t = 1)]
        version_num: i32,
    },
    /// Sign an anti-impersonation enterprise directive
    SignDirective {
        #[arg(long)]
        member_sk: String,
        #[arg(long)]
        cert_json: String,
        #[arg(long)]
        action: String,
        #[arg(long)]
        payload_json: String,
        #[arg(long)]
        nonce: String,
        #[arg(long)]
        issued_at_epoch: i64,
        #[arg(long)]
        expires_at_epoch: i64,
    },
    /// Verify a signed directive against CA public key, optional CRL, and required role
    VerifyDirective {
        #[arg(long)]
        directive_json: String,
        #[arg(long)]
        ca_pk: String,
        #[arg(long)]
        now_epoch: i64,
        #[arg(long)]
        crl_json: Option<String>,
        #[arg(long, default_value = "")]
        required_role: String,
    },
    /// Create a canonical M-of-N multi-sig proposal
    ProposalNew {
        #[arg(long)]
        proposal_id: String,
        #[arg(long)]
        action: String,
        #[arg(long)]
        payload_json: String,
        #[arg(long)]
        threshold: i32,
        #[arg(long, value_delimiter = ',')]
        allowed_roles: Vec<String>,
        #[arg(long, default_value_t = 0)]
        amount_twd: i64,
        #[arg(long, default_value_t = 0)]
        created_at_epoch: i64,
        #[arg(long, default_value_t = 0)]
        expires_at_epoch: i64,
    },
    /// Sign an M-of-N proposal (APPROVE or REJECT)
    ProposalSign {
        #[arg(long)]
        proposal_json: String,
        #[arg(long)]
        member_sk: String,
        #[arg(long)]
        cert_json: String,
        #[arg(long, default_value = "APPROVE")]
        decision: String,
        #[arg(long, default_value_t = 0)]
        signed_at_epoch: i64,
        #[arg(long, default_value = "")]
        note: String,
    },
    /// Verify M-of-N multi-sig approvals against proposal, CA public key, and optional CRL
    ProposalVerify {
        #[arg(long)]
        proposal_json: String,
        #[arg(long)]
        approvals_json: String,
        #[arg(long)]
        ca_pk: String,
        #[arg(long)]
        now_epoch: i64,
        #[arg(long)]
        crl_json: Option<String>,
    },
    /// Run pure-Rust Hybrid PQC cert & directive verification benchmark
    Bench {
        #[arg(long, default_value_t = 100)]
        iterations: usize,
    },
    /// Launch interactive 3-pane ratatui TUI dashboard
    Tui {
        /// Launch with live cryptographically verified demo data
        #[arg(long, default_value_t = false)]
        demo: bool,
        /// Optional path to a DashboardState JSON file
        #[arg(long)]
        state: Option<String>,
    },
}

fn parse_json_or_file(input: &str) -> Result<Value, String> {
    if let Some(path) = input.strip_prefix('@') {
        let raw = fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
        serde_json::from_str(&raw).map_err(|e| format!("parse {path}: {e}"))
    } else {
        serde_json::from_str(input).map_err(|e| format!("parse json: {e}"))
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Info => {
            println!("{}", serde_json::to_string_pretty(&info_json()).unwrap());
        }
        Commands::CaInit { org, kid } => {
            let kp = ca_keygen(&org, &kid).map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&kp).unwrap());
        }
        Commands::IssueCert {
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
        } => {
            let (pk, generated_sk) = match member_pk {
                Some(pk) => (pk, None),
                None => {
                    let mkp = member_keygen(&subject_id, &display_name, &role, &dept, "mem-v1")
                        .map_err(|e| e.to_string())?;
                    (mkp.pk, Some(mkp.sk))
                }
            };
            let cert = issue_cert(
                &ca_sk,
                &ca_org,
                &subject_id,
                &display_name,
                &role,
                &dept,
                &pk,
                max_amount_twd,
                valid_from_epoch,
                valid_until_epoch,
                &serial,
            )
            .map_err(|e| e.to_string())?;
            if let Some(sk) = generated_sk {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"cert": cert, "member_sk": sk})).unwrap()
                );
            } else {
                println!("{}", serde_json::to_string_pretty(&cert).unwrap());
            }
        }
        Commands::VerifyCert {
            cert_json,
            ca_pk,
            now_epoch,
            crl_json,
        } => {
            let cert = parse_json_or_file(&cert_json)?;
            let crl = match crl_json {
                Some(s) => Some(parse_json_or_file(&s)?),
                None => None,
            };
            let res = verify_cert(&cert, &ca_pk, now_epoch, crl.as_ref());
            println!("{}", serde_json::to_string_pretty(&res).unwrap());
        }
        Commands::Revoke {
            ca_sk,
            ca_org,
            serials,
            issued_at_epoch,
            version_num,
        } => {
            let crl = revoke_list_sign(&ca_sk, &ca_org, serials, issued_at_epoch, version_num)
                .map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&crl).unwrap());
        }
        Commands::SignDirective {
            member_sk,
            cert_json,
            action,
            payload_json,
            nonce,
            issued_at_epoch,
            expires_at_epoch,
        } => {
            let cert = parse_json_or_file(&cert_json)?;
            let payload = parse_json_or_file(&payload_json)?;
            let dir = sign_directive(
                &member_sk,
                &cert,
                &action,
                &payload,
                &nonce,
                issued_at_epoch,
                expires_at_epoch,
            )
            .map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&dir).unwrap());
        }
        Commands::VerifyDirective {
            directive_json,
            ca_pk,
            now_epoch,
            crl_json,
            required_role,
        } => {
            let dir = parse_json_or_file(&directive_json)?;
            let crl = match crl_json {
                Some(s) => Some(parse_json_or_file(&s)?),
                None => None,
            };
            let res = verify_directive(&dir, &ca_pk, now_epoch, crl.as_ref(), &required_role);
            println!("{}", serde_json::to_string_pretty(&res).unwrap());
        }
        Commands::ProposalNew {
            proposal_id,
            action,
            payload_json,
            threshold,
            allowed_roles,
            amount_twd,
            created_at_epoch,
            expires_at_epoch,
        } => {
            let payload = parse_json_or_file(&payload_json)?;
            let prop = proposal_create(
                &proposal_id,
                &action,
                &payload,
                threshold,
                allowed_roles,
                amount_twd,
                created_at_epoch,
                expires_at_epoch,
            )
            .map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&prop).unwrap());
        }
        Commands::ProposalSign {
            proposal_json,
            member_sk,
            cert_json,
            decision,
            signed_at_epoch,
            note,
        } => {
            let prop = parse_json_or_file(&proposal_json)?;
            let cert = parse_json_or_file(&cert_json)?;
            let appr = proposal_sign(
                &prop,
                &member_sk,
                &cert,
                &decision,
                signed_at_epoch,
                &note,
            )
            .map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&appr).unwrap());
        }
        Commands::ProposalVerify {
            proposal_json,
            approvals_json,
            ca_pk,
            now_epoch,
            crl_json,
        } => {
            let prop = parse_json_or_file(&proposal_json)?;
            let approvals = parse_json_or_file(&approvals_json)?;
            let crl = match crl_json {
                Some(s) => Some(parse_json_or_file(&s)?),
                None => None,
            };
            let res = proposal_verify(&prop, &approvals, &ca_pk, now_epoch, crl.as_ref());
            println!("{}", serde_json::to_string_pretty(&res).unwrap());
        }
        Commands::Bench { iterations } => {
            let now: i64 = 1_798_000_000;
            let ca = ca_keygen("Bench Corp", "root-bench").map_err(|e| e.to_string())?;
            let mem = member_keygen("emp-1", "Bench CFO", "CFO", "Finance", "m-1")
                .map_err(|e| e.to_string())?;
            let cert = to_value(
                issue_cert(
                    &ca.sk, "Bench Corp", "emp-1", "Bench CFO", "CFO", "Finance", &mem.pk,
                    50_000_000, now - 3600, now + 86400, "ser-bench-1",
                )
                .map_err(|e| e.to_string())?,
            )
            .unwrap();
            let dir = to_value(
                sign_directive(
                    &mem.sk,
                    &cert,
                    "WIRE_ACCOUNT_CHANGE",
                    &json!({"acct": "0012-8899"}),
                    "nonce-b1",
                    now - 10,
                    now + 600,
                )
                .map_err(|e| e.to_string())?,
            )
            .unwrap();

            let t0 = Instant::now();
            for _ in 0..iterations {
                let r = verify_cert(&cert, &ca.pk, now, None);
                assert!(r.valid);
            }
            let cert_ms = t0.elapsed().as_secs_f64() * 1000.0;

            let t1 = Instant::now();
            for _ in 0..iterations {
                let r = verify_directive(&dir, &ca.pk, now, None, "CFO");
                assert!(r.valid);
            }
            let dir_ms = t1.elapsed().as_secs_f64() * 1000.0;

            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "iterations": iterations,
                    "verify_cert_total_ms": (cert_ms * 1000.0).round() / 1000.0,
                    "verify_cert_per_op_ms": ((cert_ms / iterations.max(1) as f64) * 1000.0).round() / 1000.0,
                    "verify_directive_total_ms": (dir_ms * 1000.0).round() / 1000.0,
                    "verify_directive_per_op_ms": ((dir_ms / iterations.max(1) as f64) * 1000.0).round() / 1000.0
                }))
                .unwrap()
            );
        }
        Commands::Tui { demo, state } => {
            let dash = if let Some(path) = state {
                let raw = fs::read_to_string(&path).map_err(|e| format!("read {path}: {e}"))?;
                serde_json::from_str(&raw).map_err(|e| format!("parse {path}: {e}"))?
            } else if demo {
                tui::DashboardState::build_demo()?
            } else {
                tui::DashboardState::build_demo()?
            };
            tui::run_tui(dash)?;
        }
    }
    Ok(())
}
