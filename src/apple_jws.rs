use serde::Deserialize;

use crate::apps::{find_app_by_bundle_id, AppSpec, SubscriptionTier};
use crate::crypto::{b64_decode, b64url_decode, sha256_hex};

/// Official Apple Root CA - G3 (DER), downloaded from apple.com/certificateauthority.
/// SHA-256: 63:34:3A:BF:B8:9A:6A:03:EB:B5:7E:9B:3F:5F:A7:BE:7C:4F:5C:75:6F:30:17:B3:A8:C4:88:C3:65:3E:91:79
pub const APPLE_ROOT_CA_G3_DER: &[u8] = include_bytes!("../certs/AppleRootCA-G3.der");

/// Maximum acceptable age of a StoreKit 2 JWS `signedDate` before requiring the
/// client to re-read a fresh entitlement JWS from StoreKit 2 (7 days).
pub const MAX_JWS_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;

#[derive(Debug, Deserialize)]
pub struct StoreKitJwsHeader {
    pub alg: String,
    #[serde(default)]
    pub x5c: Vec<String>,
}

/// Decoded StoreKit 2 `JWSTransactionDecodedPayload` fields used by the gateway.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreKitTransactionPayload {
    pub original_transaction_id: String,
    pub transaction_id: String,
    pub bundle_id: String,
    pub product_id: String,
    #[serde(default)]
    pub expires_date: Option<u64>,
    #[serde(default)]
    pub revocation_date: Option<u64>,
    #[serde(default)]
    pub signed_date: Option<u64>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(rename = "type", default)]
    pub product_type: Option<String>,
}

/// Verified StoreKit 2 entitlement ready for session minting & quota accounting.
#[derive(Debug, Clone)]
pub struct VerifiedEntitlement {
    pub app: &'static AppSpec,
    pub tier: SubscriptionTier,
    pub original_transaction_id: String,
    /// Shared across iPhone, iPad, and macOS under Universal Purchase (`sha256(app_id + ":" + originalTransactionId)`).
    pub sub_hash: String,
    pub environment: String,
    pub expires_date_ms: u64,
}

/// Parsed parts of a StoreKit 2 JWS prior to cryptographic signature verification.
pub struct ParsedStoreKitJws {
    pub header: StoreKitJwsHeader,
    pub cert_chain_der: Vec<Vec<u8>>,
    pub signing_input: String,
    pub signature_raw: Vec<u8>,
    pub payload: StoreKitTransactionPayload,
}

/// Computes the anonymous subscription hash shared across iOS, iPadOS, and macOS.
pub fn compute_sub_hash(app_id: &str, original_transaction_id: &str) -> String {
    sha256_hex(format!("{app_id}:{original_transaction_id}").as_bytes())
}

pub fn parse_storekit_jws(jws: &str) -> Result<ParsedStoreKitJws, String> {
    let parts: Vec<&str> = jws.trim().split('.').collect();
    if parts.len() != 3 {
        return Err("StoreKit JWS must have 3 dot-separated segments".into());
    }
    let header_bytes = b64url_decode(parts[0])?;
    let header: StoreKitJwsHeader =
        serde_json::from_slice(&header_bytes).map_err(|e| format!("invalid JWS header: {e}"))?;
    if header.alg != "ES256" {
        return Err(format!("unsupported StoreKit JWS alg: {}", header.alg));
    }
    if header.x5c.len() < 2 || header.x5c.len() > 5 {
        return Err(format!("invalid x5c chain length: {}", header.x5c.len()));
    }
    let mut cert_chain_der = Vec::with_capacity(header.x5c.len());
    for cert_b64 in &header.x5c {
        cert_chain_der.push(b64_decode(cert_b64)?);
    }
    let payload_bytes = b64url_decode(parts[1])?;
    let payload: StoreKitTransactionPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("invalid StoreKit transaction payload: {e}"))?;
    let signature_raw = b64url_decode(parts[2])?;
    if signature_raw.len() != 64 {
        return Err(format!(
            "invalid ES256 JWS signature length: {}",
            signature_raw.len()
        ));
    }
    Ok(ParsedStoreKitJws {
        header,
        cert_chain_der,
        signing_input: format!("{}.{}", parts[0], parts[1]),
        signature_raw,
        payload,
    })
}

/// Validates business rules on a cryptographically verified StoreKit 2 payload.
pub fn validate_transaction_claims(
    payload: &StoreKitTransactionPayload,
    expected_app_id: &str,
    now_ms: u64,
) -> Result<VerifiedEntitlement, String> {
    let app = find_app_by_bundle_id(&payload.bundle_id)
        .ok_or_else(|| format!("unregistered bundleId: {}", payload.bundle_id))?;
    if app.app_id != expected_app_id {
        return Err(format!(
            "bundleId {} does not match requested app_id {}",
            payload.bundle_id, expected_app_id
        ));
    }
    let tier = app
        .tier_for_product(&payload.product_id)
        .ok_or_else(|| format!("productId {} is not an AI membership", payload.product_id))?;

    if let Some(revoked) = payload.revocation_date {
        if revoked > 0 {
            return Err("subscription transaction has been revoked".into());
        }
    }
    let expires_date_ms = payload
        .expires_date
        .ok_or_else(|| "auto-renewable subscription missing expiresDate".to_string())?;
    if expires_date_ms <= now_ms {
        return Err("AI membership subscription has expired".into());
    }
    if let Some(signed_ms) = payload.signed_date {
        if now_ms > signed_ms && (now_ms - signed_ms) > MAX_JWS_AGE_MS {
            return Err("StoreKit JWS snapshot is stale; refresh entitlement on device".into());
        }
    }
    let env = payload
        .environment
        .clone()
        .unwrap_or_else(|| "Production".into());
    if env != "Production" && env != "Sandbox" {
        return Err(format!("invalid StoreKit environment: {env}"));
    }
    if payload.original_transaction_id.trim().is_empty() {
        return Err("missing originalTransactionId".into());
    }
    let sub_hash = compute_sub_hash(app.app_id, payload.original_transaction_id.trim());
    Ok(VerifiedEntitlement {
        app,
        tier,
        original_transaction_id: payload.original_transaction_id.trim().to_string(),
        sub_hash,
        environment: env,
        expires_date_ms,
    })
}

/// Full cryptographic verification of a StoreKit 2 `jwsRepresentation` in Cloudflare Workers:
/// 1. Verifies the `x5c` certificate chain up to pinned `APPLE_ROOT_CA_G3_DER` (exact DER match).
/// 2. Checks validity period of every certificate in the chain.
/// 3. Verifies each parent->child X.509 signature via native Web Crypto (P-256 / P-384).
/// 4. Verifies the ES256 JWS signature using the leaf certificate's public key.
/// 5. Validates bundleId, productId, expiresDate, revocationDate, signedDate, and environment.
#[cfg(target_arch = "wasm32")]
pub async fn verify_storekit_jws(
    jws: &str,
    expected_app_id: &str,
    now_ms: u64,
) -> Result<VerifiedEntitlement, String> {
    use crate::crypto::{curve_from_sig_alg, curve_from_spki, der_ecdsa_sig_to_raw, subtle};
    use x509_parser::prelude::*;

    let parsed = parse_storekit_jws(jws)?;
    let now_sec = (now_ms / 1000) as i64;

    // Last certificate in x5c MUST exactly match the pinned Apple Root CA - G3 DER bytes.
    let chain = &parsed.cert_chain_der;
    let last_der = chain.last().ok_or("empty x5c chain")?;
    if last_der.as_slice() != APPLE_ROOT_CA_G3_DER {
        return Err("x5c root certificate does not match pinned Apple Root CA - G3".into());
    }

    // Parse all certificates and validate their time windows and CA constraints.
    let mut certs = Vec::with_capacity(chain.len());
    for (i, der) in chain.iter().enumerate() {
        let (_, cert) = parse_x509_certificate(der)
            .map_err(|e| format!("failed to parse x5c[{i}]: {e}"))?;
        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();
        if now_sec < not_before || now_sec > not_after {
            return Err(format!("x5c[{i}] certificate is outside validity window"));
        }
        if i > 0 {
            let is_ca = cert
                .basic_constraints()
                .ok()
                .flatten()
                .map(|bc| bc.value.ca)
                .unwrap_or(false);
            if !is_ca {
                return Err(format!("x5c[{i}] certificate is not a valid CA"));
            }
        }
        certs.push(cert);
    }

    // Verify certificate chain signatures: cert[i] signed by cert[i+1]
    for i in 0..(certs.len() - 1) {
        let child = &certs[i];
        let issuer = &certs[i + 1];
        if child.issuer() != issuer.subject() {
            return Err(format!("x5c[{i}] issuer does not match x5c[{}] subject", i + 1));
        }
        let issuer_curve = curve_from_spki(issuer.public_key())?;
        let sig_oid = child.signature_algorithm.algorithm.to_id_string();
        let sig_curve = curve_from_sig_alg(&sig_oid)?;
        let raw_sig = der_ecdsa_sig_to_raw(child.signature_value.as_ref(), issuer_curve)?;
        let ok = subtle::verify_ecdsa_spki_raw_sig(
            issuer.public_key().raw,
            issuer_curve,
            sig_curve,
            &raw_sig,
            child.tbs_certificate.as_ref(),
        )
        .await?;
        if !ok {
            return Err(format!("x5c[{i}] signature verification failed"));
        }
    }

    // Verify ES256 JWS signature using leaf certificate (certs[0]).
    let leaf = &certs[0];
    let leaf_curve = curve_from_spki(leaf.public_key())?;
    if leaf_curve != crate::crypto::EcCurve::P256 {
        return Err("StoreKit leaf certificate must use P-256 for ES256".into());
    }
    let jws_ok = subtle::verify_ecdsa_spki_raw_sig(
        leaf.public_key().raw,
        crate::crypto::EcCurve::P256,
        crate::crypto::EcCurve::P256,
        &parsed.signature_raw,
        parsed.signing_input.as_bytes(),
    )
    .await?;
    if !jws_ok {
        return Err("StoreKit JWS ES256 signature verification failed".into());
    }

    validate_transaction_claims(&parsed.payload, expected_app_id, now_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload() -> StoreKitTransactionPayload {
        StoreKitTransactionPayload {
            original_transaction_id: "2000000123456789".into(),
            transaction_id: "2000000999999999".into(),
            bundle_id: "cloud.iothub.vectorviewereditor".into(),
            product_id: "cloud.iothub.vectorviewereditor.ai.monthly".into(),
            expires_date: Some(1_900_000_000_000),
            revocation_date: None,
            signed_date: Some(1_800_000_000_000),
            environment: Some("Production".into()),
            product_type: Some("Auto-Renewable Subscription".into()),
        }
    }

    #[test]
    fn valid_entitlement_shares_sub_hash_across_ios_and_macos() {
        let now = 1_800_000_060_000;
        let p_ios = sample_payload();
        let mut p_macos = sample_payload();
        // Renewal or different device yields a new transactionId but same originalTransactionId.
        p_macos.transaction_id = "2000000888888888".into();

        let e_ios = validate_transaction_claims(&p_ios, "svg", now).unwrap();
        let e_macos = validate_transaction_claims(&p_macos, "svg", now).unwrap();
        assert_eq!(e_ios.sub_hash, e_macos.sub_hash);
        assert_eq!(e_ios.tier, SubscriptionTier::Monthly);
    }

    #[test]
    fn rejects_expired_revoked_or_wrong_app() {
        let now = 1_800_000_060_000;
        let mut expired = sample_payload();
        expired.expires_date = Some(now - 1);
        assert!(validate_transaction_claims(&expired, "svg", now).is_err());

        let mut revoked = sample_payload();
        revoked.revocation_date = Some(now - 1000);
        assert!(validate_transaction_claims(&revoked, "svg", now).is_err());

        // Cross-app spoofing rejected
        assert!(validate_transaction_claims(&sample_payload(), "cad3d", now).is_err());
    }
}
