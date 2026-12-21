# 大冠鷲 (daguanjiu) v0.1.0

<p align="center"><img src="docs/logo.png" width="180" alt="daguanjiu logo" /></p>

Crested Serpent Eagle (`daguanjiu`, SQL prefix `dgj_`) is the 21st extension in the Taiwan Wildlife PostgreSQL 19 pure-Rust family. It provides an enterprise identity trust chain, signed Certificate Revocation Lists (CRL), anti-impersonation signed directives, M-of-N multi-signature fraud-prevention approvals, and a BLAKE3 audit hash chain, packaged as a PostgreSQL 19 extension (`daguanjiu.so`), a standalone CLI, and an interactive `ratatui` TUI dashboard.

Every certificate, CRL, directive, and multi-sig approval uses standardized versioned JSON (`"format": "dgj-v1"`, `"alg": "ed25519-mldsa65"`, base64url keys and signatures) so future XMPP servers and unified XMPP clients can carry packets directly inside XMPP stanzas without schema rewrites.

## Design Highlights

- **100% Pure Rust, Zero OpenSSL**: Hybrid Post-Quantum signatures combine classical `Ed25519` (`ed25519-dalek`) and NIST FIPS 204 `ML-DSA-65` (`fips204`). Both halves must verify cleanly; tampering with either half fails verification.
- **Memory Hygiene & Constant-Time Checks**: Secret key buffers are wrapped in `zeroize::Zeroizing`, and hash/chain comparisons use `subtle::ConstantTimeEq`.
- **PostgreSQL 19 Parallel-Safe**: All 14 `dgj_*` SQL functions are `PARALLEL SAFE` (8 `IMMUTABLE` + 6 `VOLATILE`), allowing parallel scans across large identity and audit tables directly inside PostgreSQL memory.
- **Composable with `hufu` (Formosan Flying Fox)**: Verified 2-of-3 multi-sig approval packets can be sealed directly inside PostgreSQL with `hfu_seal` (`X25519 + ML-KEM-768`) for cross-border archival.
- **Interactive `ratatui` TUI**: Built into the standalone `daguanjiu` CLI (`daguanjiu tui --demo`) with three panes for Identity & CRL Roster, M-of-N Multi-Sig Progress Gauges, and Directives & BLAKE3 Audit Log.

## Workspace Layout

- `crates/daguanjiu-core` — Pure-Rust Hybrid PQC CA, CRL, directive, M-of-N multi-sig, and BLAKE3 audit chain library.
- `crates/daguanjiu-pg` — `pgrx` PostgreSQL 19 extension (`daguanjiu.so`, 14 `dgj_*` functions).
- `crates/daguanjiu-cli` — Standalone `daguanjiu` CLI and `ratatui` TUI (`daguanjiu tui --demo`).
- `tests/pg19_verify.sql` — End-to-end PostgreSQL 19 verification, `hufu` cross-extension pipeline, and 1,000-row parallel benchmark.

## SQL Function Reference (14 Functions, 14/14 PARALLEL SAFE)

| Function | Volatility | Parallel | Purpose |
| --- | --- | --- | --- |
| `dgj_version()` | IMMUTABLE | SAFE | Return extension version |
| `dgj_info()` | IMMUTABLE | SAFE | Return JSONB metadata and algorithm suite |
| `dgj_ca_keygen(org, kid)` | VOLATILE | SAFE | Generate Hybrid PQC enterprise Root CA keypair |
| `dgj_member_keygen(subject_id, display_name, role, dept, kid)` | VOLATILE | SAFE | Generate member/vendor Hybrid PQC keypair |
| `dgj_issue_cert(ca_sk, ca_org, subject_id, display_name, role, dept, member_pk, max_amount_twd, valid_from_epoch, valid_until_epoch, serial)` | VOLATILE | SAFE | Issue CA-signed identity certificate |
| `dgj_verify_cert(cert, ca_pk, now_epoch, crl)` | IMMUTABLE | SAFE | Verify certificate chain, validity window, and signed CRL |
| `dgj_revoke_list_sign(ca_sk, ca_org, revoked_serials, issued_at_epoch, version_num)` | VOLATILE | SAFE | Sign a versioned CRL with Hybrid PQC |
| `dgj_sign_directive(member_sk, cert, action, payload, nonce, issued_at_epoch, expires_at_epoch)` | VOLATILE | SAFE | Sign an anti-impersonation enterprise directive |
| `dgj_verify_directive(directive, ca_pk, now_epoch, crl, required_role)` | IMMUTABLE | SAFE | Verify directive signature, cert chain, CRL, time window, and role |
| `dgj_proposal_create(proposal_id, action, payload, threshold, allowed_roles, amount_twd, created_at_epoch, expires_at_epoch)` | IMMUTABLE | SAFE | Create canonical M-of-N proposal with BLAKE3 `proposal_hash` |
| `dgj_proposal_sign(proposal, member_sk, cert, decision, signed_at_epoch, note)` | VOLATILE | SAFE | Sign an `APPROVE` or `REJECT` vote over `proposal_hash` |
| `dgj_proposal_verify(proposal, approvals, ca_pk, now_epoch, crl)` | IMMUTABLE | SAFE | Enforce threshold, role allowlist, amount cap, CRL, and signer deduplication |
| `dgj_audit_link(prev_hash, record, context)` | IMMUTABLE | SAFE | Append canonical JSONB record to BLAKE3 audit hash chain |
| `dgj_audit_verify(entries, context)` | IMMUTABLE | SAFE | Verify full BLAKE3 audit chain integrity and locate first broken index |

## Live PostgreSQL 19.0 Benchmark

1,000-row `dgj_verify_cert` (full Hybrid PQC `Ed25519 + ML-DSA-65` verification) on PostgreSQL 19.0:

- Single-threaded (`max_parallel_workers_per_gather = 0`): `246.845 ms`
- Parallel (`max_parallel_workers_per_gather = 4`, 3 workers launched + leader): `80.263 ms` (`3.08x` speedup)

## CLI & TUI Quick Start

```bash
# Show metadata
daguanjiu info

# Generate Root CA keypair
daguanjiu ca-init --org "Seabreeze Holdings" --kid root-2026

# Run local Hybrid PQC verification benchmark
daguanjiu bench --iterations 100

# Launch interactive 3-pane ratatui TUI with live PQC demo data
daguanjiu tui --demo
```

## License

Dual-licensed under `MIT OR Apache-2.0`. See `LICENSE` and `THIRD_PARTY_NOTICES.md`.
