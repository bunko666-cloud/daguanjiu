# Third-Party Notices

`daguanjiu` is dual-licensed under MIT OR Apache-2.0.
Core pure-Rust crates used in this workspace (zero OpenSSL, zero C crypto):

- `ed25519-dalek` (BSD-3-Clause)
- `fips204` (MIT / Apache-2.0) — NIST FIPS 204 ML-DSA-65
- `blake3` (CC0-1.0 / Apache-2.0 / Apache-2.0 WITH LLVM-exception)
- `zeroize` / `subtle` / `rand_core` (MIT / Apache-2.0)
- `base64` / `hex` / `serde` / `serde_json` / `thiserror` (MIT / Apache-2.0)
- `clap` (MIT / Apache-2.0) — CLI crate only
- `ratatui` / `crossterm` (MIT) — CLI interactive TUI dashboard only
- `pgrx` (MIT) — PostgreSQL 19 extension crate only
