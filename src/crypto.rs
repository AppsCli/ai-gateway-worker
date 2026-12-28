use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Supported ECDSA curves used across Apple StoreKit 2, App Attest, and App Store Server API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcCurve {
    /// secp256r1 / prime256v1 (32-byte coordinates, SHA-256)
    P256,
    /// secp384r1 (48-byte coordinates, SHA-384)
    P384,
}

impl EcCurve {
    pub fn coord_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
        }
    }

    pub fn named_curve(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
        }
    }

    pub fn hash_name(self) -> &'static str {
        match self {
            Self::P256 => "SHA-256",
            Self::P384 => "SHA-384",
        }
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    bytes
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

pub fn b64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(s.trim())
        .map_err(|e| format!("invalid base64url: {e}"))
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD
        .decode(cleaned)
        .map_err(|e| format!("invalid base64: {e}"))
}

pub fn hmac_sha256(secret: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|e| format!("hmac init: {e}"))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Converts an ASN.1 DER-encoded ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`)
/// into the fixed-width IEEE P1363 raw format (`r || s`) required by Web Crypto `SubtleCrypto`.
pub fn der_ecdsa_sig_to_raw(der: &[u8], curve: EcCurve) -> Result<Vec<u8>, String> {
    let coord_len = curve.coord_len();
    let mut pos = 0;
    if der.get(pos) != Some(&0x30) {
        return Err("DER signature missing SEQUENCE tag".into());
    }
    pos += 1;
    let seq_len = read_der_len(der, &mut pos)?;
    if pos + seq_len > der.len() {
        return Err("DER signature truncated SEQUENCE".into());
    }
    let r = read_der_integer(der, &mut pos)?;
    let s = read_der_integer(der, &mut pos)?;

    let mut out = vec![0u8; coord_len * 2];
    copy_be_padded(r, &mut out[..coord_len])?;
    copy_be_padded(s, &mut out[coord_len..])?;
    Ok(out)
}

fn read_der_len(buf: &[u8], pos: &mut usize) -> Result<usize, String> {
    let first = *buf.get(*pos).ok_or("unexpected EOF in DER length")?;
    *pos += 1;
    if first & 0x80 == 0 {
        return Ok(first as usize);
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 {
        return Err("unsupported DER length octets".into());
    }
    let mut len = 0usize;
    for _ in 0..count {
        let b = *buf.get(*pos).ok_or("unexpected EOF in DER long length")?;
        *pos += 1;
        len = (len << 8) | (b as usize);
    }
    Ok(len)
}

fn read_der_integer<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], String> {
    if buf.get(*pos) != Some(&0x02) {
        return Err("DER signature missing INTEGER tag".into());
    }
    *pos += 1;
    let len = read_der_len(buf, pos)?;
    if *pos + len > buf.len() {
        return Err("DER INTEGER truncated".into());
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

fn copy_be_padded(int_bytes: &[u8], dst: &mut [u8]) -> Result<(), String> {
    // Strip leading sign-padding 0x00 bytes from ASN.1 signed INTEGER.
    let mut trimmed = int_bytes;
    while trimmed.len() > 1 && trimmed[0] == 0x00 {
        trimmed = &trimmed[1..];
    }
    if trimmed.len() > dst.len() {
        return Err(format!(
            "ECDSA coordinate too large: {} > {}",
            trimmed.len(),
            dst.len()
        ));
    }
    let offset = dst.len() - trimmed.len();
    dst[offset..].copy_from_slice(trimmed);
    Ok(())
}

/// Detects the EC curve from an X.509 certificate's SubjectPublicKeyInfo algorithm parameters.
pub fn curve_from_spki(spki: &x509_parser::x509::SubjectPublicKeyInfo<'_>) -> Result<EcCurve, String> {
    // OID 1.2.840.10045.3.1.7 = prime256v1 (P-256)
    // OID 1.3.132.0.34        = secp384r1 (P-384)
    let param_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|o| o.to_id_string())
        .ok_or_else(|| "SPKI missing EC named curve OID".to_string())?;
    match param_oid.as_str() {
        "1.2.840.10045.3.1.7" => Ok(EcCurve::P256),
        "1.3.132.0.34" => Ok(EcCurve::P384),
        other => Err(format!("unsupported EC curve OID: {other}")),
    }
}

/// Detects the hash/curve from an X.509 signatureAlgorithm OID.
pub fn curve_from_sig_alg(oid: &str) -> Result<EcCurve, String> {
    match oid {
        // ecdsa-with-SHA256
        "1.2.840.10045.4.3.2" => Ok(EcCurve::P256),
        // ecdsa-with-SHA384
        "1.2.840.10045.4.3.3" => Ok(EcCurve::P384),
        other => Err(format!("unsupported X.509 signature algorithm OID: {other}")),
    }
}

/// Strips PEM armor (`-----BEGIN ...-----` / `-----END ...-----`) and decodes DER bytes.
pub fn decode_pem(pem: &str) -> Result<Vec<u8>, String> {
    let body: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    b64_decode(&body)
}

/// Native Cloudflare Workers Web Crypto (`SubtleCrypto`) ECDSA verification & signing.
/// Runs in native BoringSSL outside WASM (< 0.2 ms CPU time per signature).
#[cfg(target_arch = "wasm32")]
pub mod subtle {
    use super::*;
    use js_sys::{Array, Object, Reflect, Uint8Array};
    use wasm_bindgen::prelude::*;
    use wasm_bindgen_futures::JsFuture;
    use web_sys::{Crypto, CryptoKey, SubtleCrypto};

    fn get_subtle() -> Result<SubtleCrypto, String> {
        let global = js_sys::global();
        let crypto_val = Reflect::get(&global, &JsValue::from_str("crypto"))
            .map_err(|_| "global.crypto missing".to_string())?;
        let crypto: Crypto = crypto_val
            .dyn_into()
            .map_err(|_| "global.crypto is not Crypto".to_string())?;
        Ok(crypto.subtle())
    }

    fn ec_import_params(curve: EcCurve) -> Object {
        let obj = Object::new();
        let _ = Reflect::set(&obj, &JsValue::from_str("name"), &JsValue::from_str("ECDSA"));
        let _ = Reflect::set(
            &obj,
            &JsValue::from_str("namedCurve"),
            &JsValue::from_str(curve.named_curve()),
        );
        obj
    }

    fn ecdsa_alg_params(hash_name: &str) -> Object {
        let obj = Object::new();
        let _ = Reflect::set(&obj, &JsValue::from_str("name"), &JsValue::from_str("ECDSA"));
        let hash = Object::new();
        let _ = Reflect::set(&hash, &JsValue::from_str("name"), &JsValue::from_str(hash_name));
        let _ = Reflect::set(&obj, &JsValue::from_str("hash"), &hash);
        obj
    }

    /// Verifies an ECDSA signature in IEEE P1363 raw `r || s` format using a SubjectPublicKeyInfo DER key.
    pub async fn verify_ecdsa_spki_raw_sig(
        spki_der: &[u8],
        key_curve: EcCurve,
        sig_hash_curve: EcCurve,
        raw_sig: &[u8],
        message: &[u8],
    ) -> Result<bool, String> {
        let subtle = get_subtle()?;
        let key_data = Uint8Array::from(spki_der);
        let usages = Array::of1(&JsValue::from_str("verify"));
        let import_promise = subtle
            .import_key_with_object(
                "spki",
                &key_data,
                &ec_import_params(key_curve),
                false,
                &usages,
            )
            .map_err(|e| format!("subtle.importKey(spki) failed: {e:?}"))?;
        let key_js = JsFuture::from(import_promise)
            .await
            .map_err(|e| format!("subtle.importKey(spki) rejected: {e:?}"))?;
        let crypto_key: CryptoKey = key_js
            .dyn_into()
            .map_err(|_| "imported spki is not CryptoKey".to_string())?;

        let mut sig_copy = raw_sig.to_vec();
        let mut msg_copy = message.to_vec();
        let verify_promise = subtle
            .verify_with_object_and_u8_array_and_u8_array(
                &ecdsa_alg_params(sig_hash_curve.hash_name()),
                &crypto_key,
                &mut sig_copy,
                &mut msg_copy,
            )
            .map_err(|e| format!("subtle.verify failed: {e:?}"))?;
        let ok = JsFuture::from(verify_promise)
            .await
            .map_err(|e| format!("subtle.verify rejected: {e:?}"))?;
        Ok(ok.as_bool().unwrap_or(false))
    }

    /// Verifies an ECDSA P-256 signature using a 65-byte uncompressed public key (`0x04 || X || Y`).
    pub async fn verify_ecdsa_p256_raw_key(
        uncompressed_pub_key: &[u8],
        raw_sig: &[u8],
        message: &[u8],
    ) -> Result<bool, String> {
        let subtle = get_subtle()?;
        let key_data = Uint8Array::from(uncompressed_pub_key);
        let usages = Array::of1(&JsValue::from_str("verify"));
        let import_promise = subtle
            .import_key_with_object(
                "raw",
                &key_data,
                &ec_import_params(EcCurve::P256),
                false,
                &usages,
            )
            .map_err(|e| format!("subtle.importKey(raw) failed: {e:?}"))?;
        let key_js = JsFuture::from(import_promise)
            .await
            .map_err(|e| format!("subtle.importKey(raw) rejected: {e:?}"))?;
        let crypto_key: CryptoKey = key_js
            .dyn_into()
            .map_err(|_| "imported raw key is not CryptoKey".to_string())?;

        let mut sig_copy = raw_sig.to_vec();
        let mut msg_copy = message.to_vec();
        let verify_promise = subtle
            .verify_with_object_and_u8_array_and_u8_array(
                &ecdsa_alg_params("SHA-256"),
                &crypto_key,
                &mut sig_copy,
                &mut msg_copy,
            )
            .map_err(|e| format!("subtle.verify(raw) failed: {e:?}"))?;
        let ok = JsFuture::from(verify_promise)
            .await
            .map_err(|e| format!("subtle.verify(raw) rejected: {e:?}"))?;
        Ok(ok.as_bool().unwrap_or(false))
    }

    /// Signs a message with an ECDSA P-256 PKCS#8 private key (`.p8` from App Store Connect)
    /// and returns the 64-byte IEEE P1363 raw signature (`r || s`) for ES256 JWT.
    pub async fn sign_es256_pkcs8(pkcs8_der: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
        let subtle = get_subtle()?;
        let key_data = Uint8Array::from(pkcs8_der);
        let usages = Array::of1(&JsValue::from_str("sign"));
        let import_promise = subtle
            .import_key_with_object(
                "pkcs8",
                &key_data,
                &ec_import_params(EcCurve::P256),
                false,
                &usages,
            )
            .map_err(|e| format!("subtle.importKey(pkcs8) failed: {e:?}"))?;
        let key_js = JsFuture::from(import_promise)
            .await
            .map_err(|e| format!("subtle.importKey(pkcs8) rejected: {e:?}"))?;
        let crypto_key: CryptoKey = key_js
            .dyn_into()
            .map_err(|_| "imported pkcs8 is not CryptoKey".to_string())?;

        let mut msg_copy = message.to_vec();
        let sign_promise = subtle
            .sign_with_object_and_u8_array(
                &ecdsa_alg_params("SHA-256"),
                &crypto_key,
                &mut msg_copy,
            )
            .map_err(|e| format!("subtle.sign failed: {e:?}"))?;
        let sig_buf = JsFuture::from(sign_promise)
            .await
            .map_err(|e| format!("subtle.sign rejected: {e:?}"))?;
        Ok(Uint8Array::new(&sig_buf).to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_to_raw_p256_handles_leading_zero_padding() {
        // Construct a valid DER ECDSA sig where r has leading 0x00 (33 bytes) and s is 31 bytes.
        let mut der = vec![0x30, 68, 0x02, 33, 0x00];
        der.extend(std::iter::repeat_n(0xaa, 32));
        der.push(0x02);
        der.push(31);
        der.extend(std::iter::repeat_n(0xbb, 31));

        let raw = der_ecdsa_sig_to_raw(&der, EcCurve::P256).expect("raw sig");
        assert_eq!(raw.len(), 64);
        assert!(raw[..32].iter().all(|&b| b == 0xaa));
        assert_eq!(raw[32], 0x00);
        assert!(raw[33..64].iter().all(|&b| b == 0xbb));
    }

    #[test]
    fn bundled_apple_root_cas_parse_with_p384() {
        let g3 = include_bytes!("../certs/AppleRootCA-G3.der");
        let (_, cert_g3) = x509_parser::parse_x509_certificate(g3).expect("parse AppleRootCA-G3");
        assert_eq!(curve_from_spki(cert_g3.public_key()).unwrap(), EcCurve::P384);
        assert!(cert_g3.basic_constraints().unwrap().unwrap().value.ca);

        let attest = include_bytes!("../certs/Apple_App_Attestation_Root_CA.der");
        let (_, cert_att) =
            x509_parser::parse_x509_certificate(attest).expect("parse App Attest Root CA");
        assert_eq!(curve_from_spki(cert_att.public_key()).unwrap(), EcCurve::P384);
        assert!(cert_att.basic_constraints().unwrap().unwrap().value.ca);
    }
}
