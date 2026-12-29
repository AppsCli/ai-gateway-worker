use ciborium::Value as CborValue;
use x509_parser::prelude::*;

use crate::crypto::{b64_decode, sha256};

/// Official Apple App Attestation Root CA (DER), downloaded from apple.com/certificateauthority.
/// SHA-256: 1C:B9:82:3B:A2:8B:A6:AD:2D:33:A0:06:94:1D:E2:AE:4F:51:3E:F1:D4:E8:31:B9:F7:E0:FA:7B:62:42:C9:32
pub const APPLE_APP_ATTEST_ROOT_CA_DER: &[u8] =
    include_bytes!("../certs/Apple_App_Attestation_Root_CA.der");

/// Apple App Attest credential certificate nonce extension OID.
pub const OID_APPLE_APP_ATTEST_NONCE: &str = "1.2.840.113635.100.8.2";

/// 16-byte AAGUID for App Attest production (`"appattest\0\0\0\0\0\0\0"`).
pub const AAGUID_PRODUCTION: [u8; 16] = *b"appattest\0\0\0\0\0\0\0";

/// 16-byte AAGUID for App Attest development (`"appattestdevelop"`).
pub const AAGUID_DEVELOPMENT: [u8; 16] = *b"appattestdevelop";

#[derive(Debug, Clone)]
pub struct ParsedAttestation {
    pub x5c_der: Vec<Vec<u8>>,
    pub auth_data: Vec<u8>,
    pub rp_id_hash: [u8; 32],
    pub sign_count: u32,
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    /// 65-byte uncompressed EC P-256 public key (`0x04 || X || Y`) extracted from COSE key.
    pub public_key_uncompressed: Vec<u8>,
    /// `"production"` or `"development"` derived from `aaguid`.
    pub environment: String,
}

#[derive(Debug, Clone)]
pub struct ParsedAssertion {
    pub authenticator_data: Vec<u8>,
    pub rp_id_hash: [u8; 32],
    pub sign_count: u32,
    /// ASN.1 DER ECDSA P-256 signature from Secure Enclave.
    pub signature_der: Vec<u8>,
}

/// Computes `SHA256("<TEAM_ID>.<BUNDLE_ID>")` (App ID / RP ID hash).
pub fn expected_rp_id_hash(team_id: &str, bundle_id: &str) -> [u8; 32] {
    sha256(format!("{team_id}.{bundle_id}").as_bytes())
}

/// Parses an Apple App Attest CBOR `attestationObject` (base64-encoded).
pub fn parse_attestation_object(attestation_b64: &str) -> Result<ParsedAttestation, String> {
    let raw = b64_decode(attestation_b64)?;
    let root: CborValue =
        ciborium::from_reader(raw.as_slice()).map_err(|e| format!("invalid CBOR attestation: {e}"))?;
    let map = match root {
        CborValue::Map(m) => m,
        _ => return Err("attestationObject must be a CBOR map".into()),
    };

    let fmt = cbor_map_text(&map, "fmt").ok_or("attestationObject missing fmt")?;
    if fmt != "apple-appattest" {
        return Err(format!("unexpected attestation fmt: {fmt}"));
    }

    let auth_data = cbor_map_bytes(&map, "authData")
        .ok_or("attestationObject missing authData")?
        .to_vec();

    let att_stmt = cbor_map_get(&map, "attStmt").ok_or("attestationObject missing attStmt")?;
    let att_stmt_map = match att_stmt {
        CborValue::Map(m) => m,
        _ => return Err("attStmt must be a CBOR map".into()),
    };
    let x5c_val = cbor_map_get(att_stmt_map, "x5c").ok_or("attStmt missing x5c")?;
    let x5c_arr = match x5c_val {
        CborValue::Array(a) => a,
        _ => return Err("attStmt.x5c must be an array".into()),
    };
    if x5c_arr.is_empty() || x5c_arr.len() > 4 {
        return Err(format!("invalid attStmt.x5c length: {}", x5c_arr.len()));
    }
    let mut x5c_der = Vec::with_capacity(x5c_arr.len());
    for item in x5c_arr {
        match item {
            CborValue::Bytes(b) => x5c_der.push(b.clone()),
            _ => return Err("attStmt.x5c entry must be bytes".into()),
        }
    }

    // Parse authData:
    // [0..32]  rpIdHash (32 bytes)
    // [32]     flags (1 byte)
    // [33..37] signCount (4 bytes big-endian)
    // [37..53] aaguid (16 bytes)
    // [53..55] credIdLen (2 bytes big-endian)
    // [55..55+credIdLen] credentialId
    // [55+credIdLen..]   COSE public key (optional if credential cert key is used)
    if auth_data.len() < 55 {
        return Err("authData too short for attested credential data".into());
    }
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&auth_data[0..32]);
    let sign_count = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    let mut aaguid = [0u8; 16];
    aaguid.copy_from_slice(&auth_data[37..53]);
    let environment = if aaguid == AAGUID_PRODUCTION {
        "production".to_string()
    } else if aaguid == AAGUID_DEVELOPMENT {
        "development".to_string()
    } else {
        return Err("unrecognized App Attest AAGUID".into());
    };
    let cred_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    if 55 + cred_len > auth_data.len() {
        return Err("authData truncated before end of credentialId".into());
    }
    let credential_id = auth_data[55..55 + cred_len].to_vec();

    // Extract uncompressed P-256 public key from the leaf credential certificate (x5c[0]).
    // Apple App Attest puts the EC P-256 public key in x5c[0]'s SubjectPublicKeyInfo
    // (65-byte uncompressed SEC1 point 0x04 || X || Y).
    let public_key_uncompressed = {
        let (_, cred_cert) = parse_x509_certificate(&x5c_der[0])
            .map_err(|e| format!("failed to parse App Attest leaf cert: {e}"))?;
        let pub_key_bytes = cred_cert.public_key().subject_public_key.data.as_ref();
        if pub_key_bytes.len() != 65 || pub_key_bytes[0] != 0x04 {
            return Err(format!(
                "App Attest leaf cert public key must be 65-byte uncompressed P-256 point (got {} bytes)",
                pub_key_bytes.len()
            ));
        }
        pub_key_bytes.to_vec()
    };

    Ok(ParsedAttestation {
        x5c_der,
        auth_data,
        rp_id_hash,
        sign_count,
        aaguid,
        credential_id,
        public_key_uncompressed,
        environment,
    })
}

/// Extracts the 32-byte nonce octet string from Apple App Attest leaf certificate extension
/// `1.2.840.113635.100.8.2` (`SEQUENCE { [1] EXPLICIT OCTET STRING (32 bytes) }`).
pub fn extract_app_attest_cert_nonce(leaf_cert_der: &[u8]) -> Result<[u8; 32], String> {
    let (_, cert) =
        parse_x509_certificate(leaf_cert_der).map_err(|e| format!("parse leaf cert: {e}"))?;
    for ext in cert.extensions() {
        if ext.oid.to_id_string() == OID_APPLE_APP_ATTEST_NONCE {
            let v = ext.value;
            // Apple encodes: 30 24 A1 22 04 20 <32-byte sha256 nonce>
            if v.len() >= 38 && v[0] == 0x30 && v[2] == 0xA1 && v[4] == 0x04 && v[5] == 0x20 {
                let mut nonce = [0u8; 32];
                nonce.copy_from_slice(&v[6..38]);
                return Ok(nonce);
            }
            // Fallback: scan for explicit OCTET STRING of length 0x20 (32 bytes) inside extension.
            if let Some(pos) = v.windows(2).position(|w| w == [0x04, 0x20]) {
                if pos + 34 <= v.len() {
                    let mut nonce = [0u8; 32];
                    nonce.copy_from_slice(&v[pos + 2..pos + 34]);
                    return Ok(nonce);
                }
            }
            return Err("App Attest nonce extension has unexpected ASN.1 layout".into());
        }
    }
    Err("App Attest leaf certificate missing nonce extension 1.2.840.113635.100.8.2".into())
}

/// Computes the expected App Attest attestation nonce: `SHA256(authData || SHA256(challenge))`.
pub fn expected_attestation_nonce(auth_data: &[u8], challenge: &str) -> [u8; 32] {
    expected_assertion_nonce(auth_data, challenge.as_bytes())
}

/// Computes the App Attest assertion nonce signed by Secure Enclave:
/// `nonce = SHA256(authenticatorData || SHA256(clientData))`.
///
/// Apple's Secure Enclave signs `nonce` using `ecdsaSignatureMessageX962SHA256`,
/// meaning the ECDSA signature covers `SHA256(nonce)` (i.e. `nonce` is passed as
/// the message to ECDSA-SHA256 verification).
pub fn expected_assertion_nonce(authenticator_data: &[u8], client_data_bytes: &[u8]) -> [u8; 32] {
    let client_data_hash = sha256(client_data_bytes);
    let mut buf = Vec::with_capacity(authenticator_data.len() + 32);
    buf.extend_from_slice(authenticator_data);
    buf.extend_from_slice(&client_data_hash);
    sha256(&buf)
}

/// Parses an Apple App Attest CBOR `assertion` (base64-encoded).
pub fn parse_assertion(assertion_b64: &str) -> Result<ParsedAssertion, String> {
    let raw = b64_decode(assertion_b64)?;
    let root: CborValue =
        ciborium::from_reader(raw.as_slice()).map_err(|e| format!("invalid CBOR assertion: {e}"))?;
    let map = match root {
        CborValue::Map(m) => m,
        _ => return Err("assertion must be a CBOR map".into()),
    };
    let authenticator_data = cbor_map_bytes(&map, "authenticatorData")
        .ok_or("assertion missing authenticatorData")?
        .to_vec();
    let signature_der = cbor_map_bytes(&map, "signature")
        .ok_or("assertion missing signature")?
        .to_vec();
    if authenticator_data.len() < 37 {
        return Err("assertion authenticatorData shorter than 37 bytes".into());
    }
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&authenticator_data[0..32]);
    let sign_count = u32::from_be_bytes([
        authenticator_data[33],
        authenticator_data[34],
        authenticator_data[35],
        authenticator_data[36],
    ]);
    Ok(ParsedAssertion {
        authenticator_data,
        rp_id_hash,
        sign_count,
        signature_der,
    })
}

/// Full Apple App Attest registration verification (runs in Cloudflare Workers WASM):
/// Verifies x5c chain up to pinned `APPLE_APP_ATTEST_ROOT_CA_DER`, nonce extension,
/// `keyId == SHA256(pubKey)`, `rpIdHash`, `signCount == 0`, and `credentialId == keyId`.
#[cfg(target_arch = "wasm32")]
pub async fn verify_attestation_object(
    key_id_b64: &str,
    attestation_b64: &str,
    challenge: &str,
    team_id: &str,
    bundle_id: &str,
    now_sec: i64,
) -> Result<ParsedAttestation, String> {
    use crate::crypto::{curve_from_sig_alg, curve_from_spki, der_ecdsa_sig_to_raw, subtle};

    let parsed = parse_attestation_object(attestation_b64)?;
    if parsed.sign_count != 0 {
        return Err(format!(
            "initial App Attest signCount must be 0 (got {})",
            parsed.sign_count
        ));
    }

    // Verify RP ID hash matches TeamID.BundleID.
    if parsed.rp_id_hash != expected_rp_id_hash(team_id, bundle_id) {
        return Err("App Attest rpIdHash mismatch".into());
    }

    // Verify key_id == SHA256(public_key_uncompressed) == credential_id.
    let key_id_bytes = b64_decode(key_id_b64)?;
    let pub_hash = sha256(&parsed.public_key_uncompressed);
    if key_id_bytes.as_slice() != pub_hash.as_slice() {
        return Err("App Attest keyId does not match SHA256(publicKey)".into());
    }
    if parsed.credential_id.as_slice() != key_id_bytes.as_slice() {
        return Err("App Attest credentialId does not match keyId".into());
    }

    // Verify nonce extension inside leaf certificate.
    let cert_nonce = extract_app_attest_cert_nonce(&parsed.x5c_der[0])?;
    let expected_nonce = expected_attestation_nonce(&parsed.auth_data, challenge);
    if cert_nonce != expected_nonce {
        return Err("App Attest certificate nonce mismatch".into());
    }

    // Build full certificate chain ending with pinned Apple App Attestation Root CA.
    let mut full_chain: Vec<&[u8]> = parsed.x5c_der.iter().map(|v| v.as_slice()).collect();
    if full_chain.last().copied() != Some(APPLE_APP_ATTEST_ROOT_CA_DER) {
        full_chain.push(APPLE_APP_ATTEST_ROOT_CA_DER);
    }

    let mut certs = Vec::with_capacity(full_chain.len());
    for (i, der) in full_chain.iter().enumerate() {
        let (_, cert) = parse_x509_certificate(der)
            .map_err(|e| format!("failed to parse App Attest cert[{i}]: {e}"))?;
        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();
        if now_sec < not_before || now_sec > not_after {
            return Err(format!("App Attest cert[{i}] outside validity window"));
        }
        if i > 0 {
            let is_ca = cert
                .basic_constraints()
                .ok()
                .flatten()
                .map(|bc| bc.value.ca)
                .unwrap_or(false);
            if !is_ca {
                return Err(format!("App Attest cert[{i}] is not a valid CA"));
            }
        }
        certs.push(cert);
    }

    for i in 0..(certs.len() - 1) {
        let child = &certs[i];
        let issuer = &certs[i + 1];
        if child.issuer() != issuer.subject() {
            return Err(format!("App Attest cert[{i}] issuer mismatch"));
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
            return Err(format!("App Attest cert[{i}] signature verification failed"));
        }
    }

    Ok(parsed)
}

/// Verifies a per-request App Attest assertion signed by a previously attested Secure Enclave key.
#[cfg(target_arch = "wasm32")]
pub async fn verify_assertion(
    assertion_b64: &str,
    client_data_bytes: &[u8],
    stored_pub_key_uncompressed: &[u8],
    stored_sign_count: u32,
    team_id: &str,
    bundle_id: &str,
) -> Result<u32, String> {
    use crate::crypto::{der_ecdsa_sig_to_raw, subtle, EcCurve};

    let parsed = parse_assertion(assertion_b64)?;
    if parsed.rp_id_hash != expected_rp_id_hash(team_id, bundle_id) {
        return Err("App Attest assertion rpIdHash mismatch".into());
    }
    if parsed.sign_count <= stored_sign_count {
        return Err(format!(
            "App Attest assertion signCount replay ({} <= {})",
            parsed.sign_count, stored_sign_count
        ));
    }

    // Apple App Attest assertion verification (see Apple "Validating Apps That Connect to Your Server"):
    // 1. clientDataHash = SHA256(clientData)
    // 2. nonce = SHA256(authenticatorData || clientDataHash)
    // 3. Secure Enclave signs `nonce` with ecdsaSignatureMessageX962SHA256 (which hashes `nonce`
    //    with SHA-256 once more). Web Crypto ECDSA(SHA-256) hashes its `message` once, so we
    //    pass the 32-byte `nonce` as the message.
    let nonce = expected_assertion_nonce(&parsed.authenticator_data, client_data_bytes);

    let raw_sig = der_ecdsa_sig_to_raw(&parsed.signature_der, EcCurve::P256)?;
    let ok = subtle::verify_ecdsa_p256_raw_key(stored_pub_key_uncompressed, &raw_sig, &nonce)
        .await?;
    if !ok {
        return Err("App Attest assertion ECDSA signature invalid".into());
    }
    Ok(parsed.sign_count)
}

fn cbor_map_get<'a>(map: &'a [(CborValue, CborValue)], key: &str) -> Option<&'a CborValue> {
    for (k, v) in map {
        if let CborValue::Text(s) = k {
            if s == key {
                return Some(v);
            }
        }
    }
    None
}

fn cbor_map_text<'a>(map: &'a [(CborValue, CborValue)], key: &str) -> Option<&'a str> {
    match cbor_map_get(map, key)? {
        CborValue::Text(s) => Some(s.as_str()),
        _ => None,
    }
}

fn cbor_map_bytes<'a>(map: &'a [(CborValue, CborValue)], key: &str) -> Option<&'a [u8]> {
    match cbor_map_get(map, key)? {
        CborValue::Bytes(b) => Some(b.as_slice()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    #[test]
    fn assertion_cbor_parses_rp_hash_and_sign_count() {
        let rp_hash = expected_rp_id_hash("2R74CQ6MD7", "cloud.iothub.vectorviewereditor");
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(0x01); // flags
        auth_data.extend_from_slice(&42u32.to_be_bytes());

        let sig = vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let map = CborValue::Map(vec![
            (
                CborValue::Text("authenticatorData".into()),
                CborValue::Bytes(auth_data),
            ),
            (CborValue::Text("signature".into()), CborValue::Bytes(sig.clone())),
        ]);
        let mut cbor_bytes = Vec::new();
        ciborium::into_writer(&map, &mut cbor_bytes).unwrap();
        let b64 = STANDARD.encode(&cbor_bytes);

        let parsed = parse_assertion(&b64).unwrap();
        assert_eq!(parsed.rp_id_hash, rp_hash);
        assert_eq!(parsed.sign_count, 42);
        assert_eq!(parsed.signature_der, sig);
    }

    #[test]
    fn assertion_nonce_hashes_authenticator_data_and_client_data_hash() {
        let auth_data = vec![0x11u8; 37];
        let client_data = b"chal-123:circuit:trial:deadbeef";
        let expected_client_hash = sha256(client_data);
        let mut composite = Vec::with_capacity(37 + 32);
        composite.extend_from_slice(&auth_data);
        composite.extend_from_slice(&expected_client_hash);
        let expected = sha256(&composite);

        assert_eq!(expected_assertion_nonce(&auth_data, client_data), expected);
    }
}
