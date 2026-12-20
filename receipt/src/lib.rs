use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_RECEIPT_BYTES: usize = 256 * 1024;

/// A signed receipt as served by `GET /v1/receipts/{seq}/signed`.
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
    pub seq: u64,
    pub issued_at: String,
    pub market: String,
    pub post_url: String,
    pub caller: String,
    pub x_verified: bool,
    pub posted_at: String,
    pub posted_at_source: String,
    pub text: String,
    pub text_source: String,
    pub coin: Coin,
    pub direction: String,
    pub target_label: String,
    pub target_mult: String,
    pub deadline: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_requested: Option<String>,
    pub extracted_by: String,
    pub edited_fields: Vec<String>,
    pub price_source: String,
    pub call_price: String,
    pub peak: String,
    pub peak_at: String,
    pub low: String,
    pub low_at: String,
    pub now: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hit_at: Option<String>,
    pub result: String,
    pub usd_100: String,
    pub verdict: String,
    /// Hash of the previous ledger entry, or 64 zeros for the first one.
    pub prev_hash: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Coin {
    pub symbol: String,
    pub name: String,
    pub kind: String,
    pub pair: String,
    pub unit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub venue: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub curve: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub market_cap: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("receipt exceeds {MAX_RECEIPT_BYTES} bytes")]
    TooLarge,
    #[error("invalid receipt JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported receipt version, market, direction or verdict")]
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

fn is_hash(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Verifies the issuer signature over the SHA-256 digest of the RFC 8785 receipt body.
/// The trusted key must be obtained independently of the receipt file.
pub fn verify(json: &[u8], trusted_public_key: &str) -> Result<Receipt, Error> {
    if json.len() > MAX_RECEIPT_BYTES {
        return Err(Error::TooLarge);
    }
    let receipt: Receipt = serde_json::from_slice(json)?;
    let body = &receipt.body;
    if body.version != 1
        || body.market != "ZEC/USD"
        || !matches!(body.direction.as_str(), "long" | "short")
        || !matches!(body.verdict.as_str(), "called" | "missed")
        || body.seq == 0
        || !is_hash(&body.prev_hash)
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
    let canonical = serde_json_canonicalizer::to_vec(&wire["body"])?;
    let digest = Sha256::digest(canonical);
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

/// Checks that `next` follows `previous` in the ledger: consecutive numbers and a matching hash link.
pub fn chains_to(previous: &Receipt, next: &Receipt) -> bool {
    next.body.seq == previous.body.seq + 1 && next.body.prev_hash == previous.sha256
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    fn body(seq: u64, prev: &str) -> serde_json::Value {
        serde_json::json!({
            "version": 1, "seq": seq, "issued_at": "2026-12-20T10:00:00Z", "market": "ZEC/USD",
            "post_url": "https://x.com/a/status/1", "caller": "a", "x_verified": false,
            "posted_at": "2026-12-10T10:00:00Z", "posted_at_source": "x_snowflake", "text": "$ZEC to $1,000",
            "text_source": "x_oembed",
            "coin": {"symbol": "ZEC", "name": "Zcash", "kind": "native", "pair": "ZEC/USD", "unit": "usd"},
            "direction": "long", "target_label": "$1,000", "target_mult": "2.0000", "deadline": "2026-12-17T10:00:00Z",
            "extracted_by": "rules:v1", "edited_fields": [], "price_source": "coingecko",
            "call_price": "500", "peak": "620", "peak_at": "2026-12-12T10:00:00Z", "low": "480",
            "low_at": "2026-12-11T10:00:00Z", "now": "550", "result": "1.10000000", "usd_100": "110.00",
            "verdict": "missed", "prev_hash": prev
        })
    }

    fn signed(key: &SigningKey, body: serde_json::Value) -> Vec<u8> {
        let canonical = serde_json_canonicalizer::to_vec(&body).unwrap();
        let digest = Sha256::digest(&canonical);
        let signature = key.sign(&digest);
        let key_id = hex::encode(Sha256::digest(key.verifying_key().to_bytes()));
        serde_json::to_vec(&serde_json::json!({
            "body": body, "sha256": hex::encode(digest), "key_id": key_id,
            "signature": hex::encode(signature.to_bytes())
        }))
        .unwrap()
    }

    fn issuer() -> (SigningKey, String) {
        let key = SigningKey::from_bytes(&[7; 32]);
        let public = hex::encode(key.verifying_key().to_bytes());
        (key, public)
    }

    #[test]
    fn accepts_a_valid_receipt() {
        let (key, public) = issuer();
        let receipt = verify(&signed(&key, body(1, ZERO)), &public).unwrap();
        assert_eq!(receipt.body.seq, 1);
        assert_eq!(receipt.body.verdict, "missed");
        assert_eq!(receipt.body.deadline_requested, None);
    }

    #[test]
    fn accepts_a_receipt_with_the_requested_deadline() {
        let (key, public) = issuer();
        let mut body = body(1, ZERO);
        body["deadline_requested"] = "2026-12-24T10:00:00Z".into();
        let receipt = verify(&signed(&key, body), &public).unwrap();
        assert_eq!(receipt.body.deadline_requested.as_deref(), Some("2026-12-24T10:00:00Z"));
    }

    #[test]
    fn rejects_a_changed_number() {
        let (key, public) = issuer();
        let mut file: serde_json::Value = serde_json::from_slice(&signed(&key, body(1, ZERO))).unwrap();
        file["body"]["result"] = "3.12000000".into();
        let error = verify(&serde_json::to_vec(&file).unwrap(), &public).unwrap_err();
        assert!(matches!(error, Error::DigestMismatch));
    }

    #[test]
    fn rejects_a_forged_signature() {
        let (key, public) = issuer();
        let mut file: serde_json::Value = serde_json::from_slice(&signed(&key, body(1, ZERO))).unwrap();
        let mut forged = file["signature"].as_str().unwrap().to_owned();
        forged.replace_range(0..2, if forged.starts_with("00") { "11" } else { "00" });
        file["signature"] = forged.into();
        assert!(matches!(verify(&serde_json::to_vec(&file).unwrap(), &public), Err(Error::Signature)));
    }

    #[test]
    fn rejects_another_issuer() {
        let (key, _) = issuer();
        let other = hex::encode(SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes());
        assert!(matches!(verify(&signed(&key, body(1, ZERO)), &other), Err(Error::KeyMismatch)));
    }

    #[test]
    fn rejects_unknown_fields_and_bad_versions() {
        let (key, public) = issuer();
        let mut extra = body(1, ZERO);
        extra["surprise"] = true.into();
        assert!(matches!(verify(&signed(&key, extra), &public), Err(Error::Json(_))));
        let mut old = body(1, ZERO);
        old["version"] = 2.into();
        assert!(matches!(verify(&signed(&key, old), &public), Err(Error::Unsupported)));
    }

    #[test]
    fn follows_the_hash_chain() {
        let (key, public) = issuer();
        let first = verify(&signed(&key, body(1, ZERO)), &public).unwrap();
        let second = verify(&signed(&key, body(2, &first.sha256)), &public).unwrap();
        let skipped = verify(&signed(&key, body(3, &first.sha256)), &public).unwrap();
        assert!(chains_to(&first, &second));
        assert!(!chains_to(&first, &skipped));
        assert!(!chains_to(&second, &first));
    }
}
