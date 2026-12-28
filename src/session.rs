use serde::{Deserialize, Serialize};

use crate::apps::SubscriptionTier;
use crate::crypto::{b64url_decode, b64url_encode, constant_time_eq, hmac_sha256};

pub const SESSION_TTL_SECONDS: u64 = 15 * 60; // 15 minutes

/// Short-lived Worker-signed HMAC-SHA256 session claims.
///
/// Issued by `POST /v1/auth/exchange` after verifying the Apple StoreKit 2 JWS
/// (plus App Attest + App Store Server API revocation status). Subsequent calls
/// to `/v1/ai/generate` validate this token in ~0.02 ms without re-verifying
/// the 3-certificate Apple X.509 chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionClaims {
    pub app_id: String,
    pub bundle_id: String,
    /// Anonymous SHA-256 hash of `app_id + ":" + originalTransactionId`.
    /// Identical across iPhone, iPad, and macOS under Universal Purchase,
    /// guaranteeing one shared 50/day quota across all of the user's Apple devices.
    pub sub_hash: String,
    /// `"Production"` or `"Sandbox"`
    pub env: String,
    pub tier: SubscriptionTier,
    /// Whether this session was backed by hardware Apple App Attest.
    pub attested: bool,
    /// Optional App Attest `key_id` bound to this session for per-request assertions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// Issued-at Unix timestamp (seconds).
    pub iat: u64,
    /// Expiration Unix timestamp (seconds).
    pub exp: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct JwtHeader {
    alg: String,
    typ: String,
}

pub fn mint_session_token(claims: &SessionClaims, secret: &[u8]) -> Result<String, String> {
    if secret.len() < 16 {
        return Err("SESSION_HMAC_SECRET must be at least 16 bytes".into());
    }
    let header_json = serde_json::to_vec(&JwtHeader {
        alg: "HS256".into(),
        typ: "JWT".into(),
    })
    .map_err(|e| format!("encode jwt header: {e}"))?;
    let payload_json =
        serde_json::to_vec(claims).map_err(|e| format!("encode jwt claims: {e}"))?;
    let signing_input = format!(
        "{}.{}",
        b64url_encode(&header_json),
        b64url_encode(&payload_json)
    );
    let sig = hmac_sha256(secret, signing_input.as_bytes())?;
    Ok(format!("{}.{}", signing_input, b64url_encode(&sig)))
}

pub fn verify_session_token(
    token: &str,
    secret: &[u8],
    now_sec: u64,
) -> Result<SessionClaims, String> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 {
        return Err("malformed session token".into());
    }
    let header_bytes = b64url_decode(parts[0])?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|e| format!("invalid jwt header: {e}"))?;
    if header.alg != "HS256" {
        return Err("unsupported session token alg".into());
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let expected = hmac_sha256(secret, signing_input.as_bytes())?;
    let provided = b64url_decode(parts[2])?;
    if !constant_time_eq(&expected, &provided) {
        return Err("invalid session token signature".into());
    }
    let payload_bytes = b64url_decode(parts[1])?;
    let claims: SessionClaims =
        serde_json::from_slice(&payload_bytes).map_err(|e| format!("invalid jwt payload: {e}"))?;
    if claims.exp <= now_sec {
        return Err("session token expired".into());
    }
    if claims.iat > now_sec + 60 {
        return Err("session token issued in the future".into());
    }
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_token_roundtrip_and_tamper_rejection() {
        let secret = b"super-secret-32-byte-worker-hmac-key";
        let claims = SessionClaims {
            app_id: "svg".into(),
            bundle_id: "cloud.iothub.vectorviewereditor".into(),
            sub_hash: "abc123".into(),
            env: "Production".into(),
            tier: SubscriptionTier::Monthly,
            attested: true,
            key_id: Some("key-1".into()),
            iat: 1_700_000_000,
            exp: 1_700_000_900,
        };
        let token = mint_session_token(&claims, secret).unwrap();
        let verified = verify_session_token(&token, secret, 1_700_000_100).unwrap();
        assert_eq!(verified, claims);

        // Expired token rejected
        assert!(verify_session_token(&token, secret, 1_700_001_000).is_err());

        // Tampered token rejected
        let mut tampered = token.clone();
        tampered.push('x');
        assert!(verify_session_token(&tampered, secret, 1_700_000_100).is_err());
    }
}
