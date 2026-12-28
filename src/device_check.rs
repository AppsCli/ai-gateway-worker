use serde::Serialize;

/// Maximum lifetime free trial generations per physical Apple device.
/// Encoded in Apple DeviceCheck's 2 hardware bits:
/// - (bit1=0, bit0=0) => 0 used (3 remaining)
/// - (bit1=0, bit0=1) => 1 used (2 remaining)
/// - (bit1=1, bit0=0) => 2 used (1 remaining)
/// - (bit1=1, bit0=1) => 3 used (0 remaining — exhausted permanently, survives reinstall & wipe)
pub const LIFETIME_FREE_TRIAL_LIMIT: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DeviceTrialBits {
    pub bit0: bool,
    pub bit1: bool,
    pub used: u8,
    pub limit: u8,
    pub remaining: u8,
}

impl DeviceTrialBits {
    pub fn from_bits(bit0: bool, bit1: bool) -> Self {
        let used = (if bit1 { 2 } else { 0 }) + (if bit0 { 1 } else { 0 });
        Self {
            bit0,
            bit1,
            used,
            limit: LIFETIME_FREE_TRIAL_LIMIT,
            remaining: LIFETIME_FREE_TRIAL_LIMIT.saturating_sub(used),
        }
    }

    pub fn from_used(used: u8) -> Self {
        let clamped = used.min(LIFETIME_FREE_TRIAL_LIMIT);
        Self::from_bits((clamped & 1) != 0, (clamped & 2) != 0)
    }

    pub fn next_after_use(self) -> Option<Self> {
        if self.used >= LIFETIME_FREE_TRIAL_LIMIT {
            return None;
        }
        Some(Self::from_used(self.used + 1))
    }
}

pub const DEVICECHECK_PROD_BASE: &str = "https://api.devicecheck.apple.com";
pub const DEVICECHECK_DEV_BASE: &str = "https://api.development.devicecheck.apple.com";

#[cfg(target_arch = "wasm32")]
pub mod wasm {
    use super::*;
    use crate::crypto::{b64url_encode, decode_pem, sha256_hex, subtle};
    use crate::quota::utc_day_string;
    use serde::Deserialize;
    use worker::{D1Database, Fetch, Headers, Method, Request, RequestInit};

    pub struct DeviceCheckCredentials {
        pub team_id: String,
        pub key_id: String,
        pub private_key_pem: String,
    }

    #[derive(Debug, Deserialize)]
    struct QueryTwoBitsResponse {
        #[serde(default)]
        bit0: bool,
        #[serde(default)]
        bit1: bool,
    }

    #[derive(Debug, Deserialize)]
    struct CountRow {
        req_count: i64,
    }

    /// Queries the physical device's 2-bit state from Apple DeviceCheck servers.
    /// Automatically falls back to Apple's development DeviceCheck endpoint when
    /// `allow_dev_fallback` is true and production rejects a debug/TestFlight token.
    pub async fn query_device_trial(
        creds: &DeviceCheckCredentials,
        device_token: &str,
        allow_dev_fallback: bool,
        now_ms: u64,
    ) -> Result<(DeviceTrialBits, &'static str), (u16, String)> {
        let jwt = sign_devicecheck_jwt(creds, (now_ms / 1000) as i64)
            .await
            .map_err(|e| (500, format!("DeviceCheck JWT sign failed: {e}")))?;

        match query_endpoint(DEVICECHECK_PROD_BASE, &jwt, device_token, now_ms).await {
            Ok(bits) => Ok((bits, DEVICECHECK_PROD_BASE)),
            Err((400, msg)) if allow_dev_fallback => {
                let bits = query_endpoint(DEVICECHECK_DEV_BASE, &jwt, device_token, now_ms)
                    .await
                    .map_err(|(_, dev_err)| {
                        (401, format!("DeviceCheck token invalid (prod: {msg}; dev: {dev_err})"))
                    })?;
                Ok((bits, DEVICECHECK_DEV_BASE))
            }
            Err(e) => Err(e),
        }
    }

    /// Updates the physical device's 2-bit counter on Apple DeviceCheck servers.
    pub async fn update_device_trial(
        creds: &DeviceCheckCredentials,
        base_url: &str,
        device_token: &str,
        next: DeviceTrialBits,
        now_ms: u64,
    ) -> Result<(), (u16, String)> {
        let jwt = sign_devicecheck_jwt(creds, (now_ms / 1000) as i64)
            .await
            .map_err(|e| (500, format!("DeviceCheck JWT sign failed: {e}")))?;

        let tx_id = make_tx_id();
        let body = serde_json::json!({
            "device_token": device_token.trim(),
            "transaction_id": tx_id,
            "timestamp": now_ms,
            "bit0": next.bit0,
            "bit1": next.bit1,
        })
        .to_string();

        let mut headers = Headers::new();
        headers
            .set("Authorization", &format!("Bearer {jwt}"))
            .map_err(|e| (500, e.to_string()))?;
        headers
            .set("Content-Type", "application/json")
            .map_err(|e| (500, e.to_string()))?;

        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(wasm_bindgen::JsValue::from_str(&body)));

        let url = format!("{base_url}/v1/update_two_bits");
        let req = Request::new_with_init(&url, &init).map_err(|e| (500, e.to_string()))?;
        let mut resp = Fetch::Request(req)
            .send()
            .await
            .map_err(|e| (502, format!("DeviceCheck update fetch failed: {e}")))?;

        let status = resp.status_code();
        if status < 200 || status >= 300 {
            let text = resp.text().await.unwrap_or_default();
            return Err((
                502,
                format!("Apple DeviceCheck update_two_bits failed (HTTP {status}): {text}"),
            ));
        }
        Ok(())
    }

    /// Enforces global daily free-trial cap and per-IP daily trial cap in D1.
    pub async fn check_and_consume_trial_guards(
        db: &D1Database,
        client_ip: &str,
        global_daily_cap: u32,
        ip_daily_cap: u32,
        now_sec: u64,
    ) -> Result<(), (u16, String)> {
        let day = utc_day_string(now_sec);

        if global_daily_cap > 0 {
            if let Ok(Some(row)) = db
                .prepare("SELECT req_count FROM global_trial_daily_usage WHERE utc_day = ?1")
                .bind(&[day.clone().into()])
                .map_err(|e| (500, e.to_string()))?
                .first::<CountRow>(None)
                .await
            {
                if row.req_count >= global_daily_cap as i64 {
                    return Err((
                        503,
                        "Daily free trial capacity reached. Subscribe to AI Membership for instant access.".into(),
                    ));
                }
            }
        }

        let ip_hash = sha256_hex(format!("{client_ip}:{day}").as_bytes());
        if ip_daily_cap > 0 {
            let res = db
                .prepare(
                    "INSERT INTO trial_ip_daily_usage (ip_day_hash, req_count, updated_at)
                     VALUES (?1, 1, ?2)
                     ON CONFLICT(ip_day_hash) DO UPDATE SET
                       req_count = req_count + 1,
                       updated_at = excluded.updated_at
                     WHERE trial_ip_daily_usage.req_count < ?3",
                )
                .bind(&[
                    ip_hash.into(),
                    (now_sec as f64).into(),
                    (ip_daily_cap as f64).into(),
                ])
                .map_err(|e| (500, e.to_string()))?
                .run()
                .await
                .map_err(|e| (500, e.to_string()))?;

            let changes = res
                .meta()
                .ok()
                .flatten()
                .and_then(|m| m.changes)
                .unwrap_or(0);
            if changes == 0 {
                return Err((
                    429,
                    "Too many free trial requests from this network today. Please subscribe to AI Membership.".into(),
                ));
            }
        }

        if let Ok(stmt) = db
            .prepare(
                "INSERT INTO global_trial_daily_usage (utc_day, req_count, updated_at)
                 VALUES (?1, 1, ?2)
                 ON CONFLICT(utc_day) DO UPDATE SET
                   req_count = req_count + 1,
                   updated_at = excluded.updated_at",
            )
            .bind(&[day.into(), (now_sec as f64).into()])
        {
            let _ = stmt.run().await;
        }
        Ok(())
    }

    async fn query_endpoint(
        base_url: &str,
        jwt: &str,
        device_token: &str,
        now_ms: u64,
    ) -> Result<DeviceTrialBits, (u16, String)> {
        let tx_id = make_tx_id();
        let body = serde_json::json!({
            "device_token": device_token.trim(),
            "transaction_id": tx_id,
            "timestamp": now_ms,
        })
        .to_string();

        let mut headers = Headers::new();
        headers
            .set("Authorization", &format!("Bearer {jwt}"))
            .map_err(|e| (500, e.to_string()))?;
        headers
            .set("Content-Type", "application/json")
            .map_err(|e| (500, e.to_string()))?;

        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(wasm_bindgen::JsValue::from_str(&body)));

        let url = format!("{base_url}/v1/query_two_bits");
        let req = Request::new_with_init(&url, &init).map_err(|e| (500, e.to_string()))?;
        let mut resp = Fetch::Request(req)
            .send()
            .await
            .map_err(|e| (502, format!("DeviceCheck query fetch failed: {e}")))?;

        let status = resp.status_code();
        let text = resp.text().await.unwrap_or_default();

        if status == 400 {
            return Err((400, text));
        }
        if status < 200 || status >= 300 {
            return Err((
                502,
                format!("Apple DeviceCheck query_two_bits failed (HTTP {status}): {text}"),
            ));
        }

        // Apple returns HTTP 200 with plain text "Failed to find bit state"
        // when no bits have ever been written for this physical device.
        let trimmed = text.trim();
        if trimmed.is_empty()
            || !trimmed.starts_with('{')
            || trimmed.to_ascii_lowercase().contains("failed to find bit state")
        {
            return Ok(DeviceTrialBits::from_bits(false, false));
        }

        let parsed: QueryTwoBitsResponse = serde_json::from_str(trimmed)
            .map_err(|e| (502, format!("invalid DeviceCheck JSON: {e}")))?;
        Ok(DeviceTrialBits::from_bits(parsed.bit0, parsed.bit1))
    }

    async fn sign_devicecheck_jwt(
        creds: &DeviceCheckCredentials,
        now_sec: i64,
    ) -> Result<String, String> {
        let header = serde_json::json!({
            "alg": "ES256",
            "kid": creds.key_id,
        });
        let payload = serde_json::json!({
            "iss": creds.team_id,
            "iat": now_sec,
        });
        let signing_input = format!(
            "{}.{}",
            b64url_encode(&serde_json::to_vec(&header).map_err(|e| e.to_string())?),
            b64url_encode(&serde_json::to_vec(&payload).map_err(|e| e.to_string())?),
        );
        let pkcs8_der = decode_pem(&creds.private_key_pem)?;
        let sig = subtle::sign_es256_pkcs8(&pkcs8_der, signing_input.as_bytes()).await?;
        Ok(format!("{signing_input}.{}", b64url_encode(&sig)))
    }

    fn make_tx_id() -> String {
        let mut b = [0u8; 16];
        let _ = getrandom::getrandom(&mut b);
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        format!(
            "{}-{}-{}-{}-{}",
            hex::encode(&b[0..4]),
            hex::encode(&b[4..6]),
            hex::encode(&b[6..8]),
            hex::encode(&b[8..10]),
            hex::encode(&b[10..16]),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devicecheck_two_bit_state_machine_counts_zero_to_three_and_stops() {
        let s0 = DeviceTrialBits::from_bits(false, false);
        assert_eq!(s0.used, 0);
        assert_eq!(s0.remaining, 3);

        let s1 = s0.next_after_use().expect("1st trial");
        assert_eq!((s1.bit1, s1.bit0, s1.used, s1.remaining), (false, true, 1, 2));

        let s2 = s1.next_after_use().expect("2nd trial");
        assert_eq!((s2.bit1, s2.bit0, s2.used, s2.remaining), (true, false, 2, 1));

        let s3 = s2.next_after_use().expect("3rd trial");
        assert_eq!((s3.bit1, s3.bit0, s3.used, s3.remaining), (true, true, 3, 0));

        // 4th attempt is permanently blocked on this physical Apple device.
        assert!(s3.next_after_use().is_none());
    }
}
