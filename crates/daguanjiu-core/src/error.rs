use thiserror::Error;

#[derive(Debug, Error)]
pub enum DgjError {
    #[error("invalid parameter: {0}")]
    InvalidParameter(String),
    #[error("invalid base64: {0}")]
    InvalidBase64(String),
    #[error("invalid key material: {0}")]
    InvalidKey(String),
    #[error("invalid signature format: {0}")]
    InvalidSignature(String),
    #[error("invalid json payload: {0}")]
    InvalidJson(String),
    #[error("cryptographic failure: {0}")]
    Crypto(String),
}

pub type Result<T> = std::result::Result<T, DgjError>;
