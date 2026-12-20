use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_RECEIPT_BYTES: usize = 256 * 1024;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub body: Body,
    pub sha256: String,
    pub key_id: String,
    pub signature: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Body {
    pub version: u32,
    pub id: String,
    pub issued_at: String,
    pub market: String,
    pub posted_at_source: String,
    pub payment: Payment,
    pub assessment: Assessment,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Payment {
    pub network: String,
    pub amount_zat: u64,
    pub confirmations: u32,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Assessment {
    pub call: Call,
    pub prices: Snapshot,
    pub result: Outcome,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub text: String,
    pub posted_at: String,
    pub deadline: String,
    pub direction: String,
    pub target_usd: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub source: String,
    pub interval: String,
    pub fetched_at: String,
    pub points: Vec<PricePoint>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PricePoint {
    pub at: String,
    pub usd: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    pub start: PricePoint,
    pub high: PricePoint,
    pub low: PricePoint,
    pub end: PricePoint,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hit_at: Option<String>,
    pub verdict: String,
    pub multiple: String,
    pub usd_100: String,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("receipt exceeds {MAX_RECEIPT_BYTES} bytes")]
    TooLarge,
    #[error("invalid receipt JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported receipt version, market or payment network")]
    Unsupported,
    #[error("expected a trusted 32-byte Ed25519 public key in hex")]
    InvalidKey,
    #[error("receipt key ID differs from the trusted key")]
    KeyMismatch,
    #[error("receipt payload does not match the SHA-256 digest")]
    DigestMismatch,
    #[error("receipt signature is invalid")]
    Signature,
}

/// Verifies the issuer signature over the SHA-256 digest of the RFC 8785 receipt body.
/// The trusted key must be obtained independently of the receipt file.
pub fn verify(json: &[u8], trusted_public_key: &str) -> Result<Receipt, Error> {
    if json.len() > MAX_RECEIPT_BYTES {
        return Err(Error::TooLarge);
    }
    let receipt: Receipt = serde_json::from_slice(json)?;
    if receipt.body.version != 1
        || receipt.body.market != "ZEC/USD"
        || receipt.body.payment.network != "zcash:testnet"
        || receipt.body.payment.amount_zat == 0
        || receipt.body.payment.confirmations == 0
    {
        return Err(Error::Unsupported);
    }
    let mut key_bytes = [0; 32];
    hex::decode_to_slice(trusted_public_key, &mut key_bytes).map_err(|_| Error::InvalidKey)?;
    let trusted = VerifyingKey::from_bytes(&key_bytes).map_err(|_| Error::InvalidKey)?;
    if receipt.key_id != hex::encode(Sha256::digest(key_bytes)) {
        return Err(Error::KeyMismatch);
    }
    // Hash the actual wire body after validating its type, including explicit null fields.
    let wire: serde_json::Value = serde_json::from_slice(json)?;
    let body = serde_json_canonicalizer::to_vec(&wire["body"])?;
    let digest = Sha256::digest(body);
    if receipt.sha256 != hex::encode(digest) {
        return Err(Error::DigestMismatch);
    }
    let mut signature = [0; 64];
    hex::decode_to_slice(&receipt.signature, &mut signature).map_err(|_| Error::Signature)?;
    trusted
        .verify_strict(&digest, &Signature::from_bytes(&signature))
        .map_err(|_| Error::Signature)?;
    Ok(receipt)
}
