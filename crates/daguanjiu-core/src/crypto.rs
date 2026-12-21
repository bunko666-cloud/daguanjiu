use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer as PqcSigner, Verifier as PqcVerifier};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::error::{DgjError, Result};

pub const FORMAT_V1: &str = "dgj-v1";
pub const ALG_HYBRID_SIG: &str = "ed25519-mldsa65";

const PK_MAGIC: &[u8; 4] = b"DGPK";
const SK_MAGIC: &[u8; 4] = b"DGSK";
const SIG_MAGIC: &[u8; 4] = b"DGS1";
const VERSION_1: u8 = 0x01;
const ALG_ID_ED25519_MLDSA65: u8 = 0x20;
const FRAME_HEADER_LEN: usize = 6; // 4 magic + 1 ver + 1 alg

const ED25519_PK_LEN: usize = 32;
const ED25519_SK_LEN: usize = 32;
const ED25519_SIG_LEN: usize = 64;
const MLDSA65_PK_LEN: usize = ml_dsa_65::PK_LEN; // 1952
const MLDSA65_SK_LEN: usize = ml_dsa_65::SK_LEN; // 4032
const MLDSA65_SIG_LEN: usize = ml_dsa_65::SIG_LEN; // 3309

pub fn encode_b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode_b64(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim();
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .map_err(|e| DgjError::InvalidBase64(e.to_string()))
}

fn encode_frame(magic: &[u8; 4], part1: &[u8], part2: &[u8]) -> String {
    let mut buf = Zeroizing::new(Vec::with_capacity(FRAME_HEADER_LEN + part1.len() + part2.len()));
    buf.extend_from_slice(magic);
    buf.push(VERSION_1);
    buf.push(ALG_ID_ED25519_MLDSA65);
    buf.extend_from_slice(part1);
    buf.extend_from_slice(part2);
    encode_b64(&buf)
}

fn decode_frame(
    b64: &str,
    expected_magic: &[u8; 4],
    expected_payload_len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let raw = Zeroizing::new(decode_b64(b64)?);
    if raw.len() != FRAME_HEADER_LEN + expected_payload_len {
        return Err(DgjError::InvalidKey(format!(
            "unexpected framed length: got {}, expected {}",
            raw.len(),
            FRAME_HEADER_LEN + expected_payload_len
        )));
    }
    if &raw[0..4] != expected_magic {
        return Err(DgjError::InvalidKey("invalid frame magic".into()));
    }
    if raw[4] != VERSION_1 {
        return Err(DgjError::InvalidKey(format!(
            "unsupported frame version 0x{:02x}",
            raw[4]
        )));
    }
    if raw[5] != ALG_ID_ED25519_MLDSA65 {
        return Err(DgjError::InvalidKey(format!(
            "unsupported algorithm id 0x{:02x}",
            raw[5]
        )));
    }
    Ok(Zeroizing::new(raw[FRAME_HEADER_LEN..].to_vec()))
}

/// Generate a fresh Hybrid PQC (Ed25519 + ML-DSA-65) keypair as base64url framed strings (pk, sk).
pub fn hybrid_keygen() -> Result<(String, String)> {
    let ed_sk = SigningKey::generate(&mut OsRng);
    let ed_vk = ed_sk.verifying_key();
    let ed_sk_bytes = Zeroizing::new(ed_sk.to_bytes());

    let (ml_pk, ml_sk) = ml_dsa_65::try_keygen()
        .map_err(|e| DgjError::Crypto(format!("ML-DSA-65 keygen failed: {e}")))?;
    let ml_pk_bytes = ml_pk.into_bytes();
    let ml_sk_bytes = Zeroizing::new(ml_sk.into_bytes());

    let pk = encode_frame(PK_MAGIC, ed_vk.as_bytes(), &ml_pk_bytes);
    let sk = encode_frame(SK_MAGIC, ed_sk_bytes.as_ref(), ml_sk_bytes.as_ref());
    Ok((pk, sk))
}

/// Validate that a public key string is a well-formed framed Ed25519+ML-DSA-65 public key.
pub fn validate_pk(pk: &str) -> Result<()> {
    let payload = decode_frame(pk, PK_MAGIC, ED25519_PK_LEN + MLDSA65_PK_LEN)?;
    let mut ed_pk_arr = [0u8; ED25519_PK_LEN];
    ed_pk_arr.copy_from_slice(&payload[..ED25519_PK_LEN]);
    VerifyingKey::from_bytes(&ed_pk_arr)
        .map_err(|e| DgjError::InvalidKey(format!("invalid Ed25519 pk: {e}")))?;

    let mut ml_pk_arr = [0u8; MLDSA65_PK_LEN];
    ml_pk_arr.copy_from_slice(&payload[ED25519_PK_LEN..]);
    ml_dsa_65::PublicKey::try_from_bytes(ml_pk_arr)
        .map_err(|e| DgjError::InvalidKey(format!("invalid ML-DSA-65 pk: {e}")))?;
    Ok(())
}

fn domain_digest(domain: &str, message: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("daguanjiu-hybrid-sig-v1");
    hasher.update(&(domain.len() as u32).to_be_bytes());
    hasher.update(domain.as_bytes());
    hasher.update(&(message.len() as u64).to_be_bytes());
    hasher.update(message);
    *hasher.finalize().as_bytes()
}

/// Produce a Hybrid PQC signature (Ed25519 + ML-DSA-65) over domain || message.
pub fn hybrid_sign(sk: &str, domain: &str, message: &[u8]) -> Result<String> {
    let payload = decode_frame(sk, SK_MAGIC, ED25519_SK_LEN + MLDSA65_SK_LEN)?;

    let mut ed_sk_arr = Zeroizing::new([0u8; ED25519_SK_LEN]);
    ed_sk_arr.copy_from_slice(&payload[..ED25519_SK_LEN]);
    let ed_sk = SigningKey::from_bytes(&ed_sk_arr);

    let mut ml_sk_arr = Zeroizing::new([0u8; MLDSA65_SK_LEN]);
    ml_sk_arr.copy_from_slice(&payload[ED25519_SK_LEN..]);
    let ml_sk = ml_dsa_65::PrivateKey::try_from_bytes(*ml_sk_arr)
        .map_err(|e| DgjError::InvalidKey(format!("invalid ML-DSA-65 sk: {e}")))?;

    let digest = domain_digest(domain, message);
    let ed_sig = ed_sk.sign(&digest);
    let ml_sig = ml_sk
        .try_sign(&digest, b"dgj-v1")
        .map_err(|e| DgjError::Crypto(format!("ML-DSA-65 sign failed: {e}")))?;

    Ok(encode_frame(SIG_MAGIC, &ed_sig.to_bytes(), &ml_sig))
}

/// Verify BOTH Ed25519 and ML-DSA-65 halves of a Hybrid PQC signature.
/// Never panics on malformed inputs.
pub fn hybrid_verify(pk: &str, domain: &str, message: &[u8], sig_b64: &str) -> bool {
    let pk_payload = match decode_frame(pk, PK_MAGIC, ED25519_PK_LEN + MLDSA65_PK_LEN) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let sig_payload = match decode_frame(sig_b64, SIG_MAGIC, ED25519_SIG_LEN + MLDSA65_SIG_LEN) {
        Ok(v) => v,
        Err(_) => return false,
    };

    let mut ed_pk_arr = [0u8; ED25519_PK_LEN];
    ed_pk_arr.copy_from_slice(&pk_payload[..ED25519_PK_LEN]);
    let ed_vk = match VerifyingKey::from_bytes(&ed_pk_arr) {
        Ok(v) => v,
        Err(_) => return false,
    };

    let mut ml_pk_arr = [0u8; MLDSA65_PK_LEN];
    ml_pk_arr.copy_from_slice(&pk_payload[ED25519_PK_LEN..]);
    let ml_pk = match ml_dsa_65::PublicKey::try_from_bytes(ml_pk_arr) {
        Ok(v) => v,
        Err(_) => return false,
    };

    let mut ed_sig_arr = [0u8; ED25519_SIG_LEN];
    ed_sig_arr.copy_from_slice(&sig_payload[..ED25519_SIG_LEN]);
    let ed_sig = EdSignature::from_bytes(&ed_sig_arr);

    let mut ml_sig_arr = [0u8; MLDSA65_SIG_LEN];
    ml_sig_arr.copy_from_slice(&sig_payload[ED25519_SIG_LEN..]);

    let digest = domain_digest(domain, message);
    let ed_ok = ed_vk.verify(&digest, &ed_sig).is_ok();
    let ml_ok = ml_pk.verify(&digest, &ml_sig_arr, b"dgj-v1");
    ed_ok && ml_ok
}

/// Generate a random hex serial identifier (e.g. "dgj-9a4f...").
pub fn random_serial() -> String {
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    format!("dgj-{}", hex::encode(bytes))
}
