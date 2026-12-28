/// App Store Server API v1 subscription status & refund/revocation revalidator.
///
/// Zero user database required: signs a short-lived ES256 JWT with Apple's `.p8`
/// In-App Purchase key (stored in Cloudflare Secrets), queries Apple's authoritative
/// `GET /inApps/v1/subscriptions/{originalTransactionId}`, and caches the boolean
/// active/revoked status in D1 `sub_status_cache` for 6 hours (active) or 24 hours
/// (revoked/expired).
///
/// Apple `status` codes:
/// - `1`: Active
/// - `2`: Expired
/// - `3`: In Billing Retry Period
/// - `4`: In Billing Grace Period
/// - `5`: Revoked (refunded / family sharing revoked)
pub const STATUS_ACTIVE: i64 = 1;
pub const STATUS_EXPIRED: i64 = 2;
pub const STATUS_BILLING_RETRY: i64 = 3;
pub const STATUS_GRACE_PERIOD: i64 = 4;
pub const STATUS_REVOKED: i64 = 5;

pub fn is_apple_status_entitled(status: i64) -> bool {
    status == STATUS_ACTIVE || status == STATUS_GRACE_PERIOD
}

pub fn apple_server_api_base(environment: &str) -> &'static str {
    if environment.eq_ignore_ascii_case("Sandbox") {
        "https://api.storekit-sandbox.itunes.apple.com"
    } else {
        "https://api.storekit.itunes.apple.com"
    }
}

#[cfg(target_arch = "wasm32")]
pub mod wasm {
    use super::*;
    use crate::crypto::{b64url_encode, decode_pem, subtle};
    use serde::Deserialize;
    use worker::{D1Database, Fetch, Headers, Method, Request, RequestInit};

    const CACHE_TTL_ACTIVE_SEC: i64 = 6 * 60 * 60; // 6 hours
    const CACHE_TTL_INACTIVE_SEC: i64 = 24 * 60 * 60; // 24 hours

    #[derive(Debug, Deserialize)]
    struct CachedRow {
        apple_status: i64,
        revoked: i64,
        next_check_at: i64,
    }

    #[derive(Debug, Deserialize)]
    struct StatusResponse {
        #[serde(default)]
        data: Vec<SubscriptionGroupItem>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SubscriptionGroupItem {
        #[serde(default)]
        last_transactions: Vec<LastTransactionItem>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct LastTransactionItem {
        #[serde(default)]
        original_transaction_id: String,
        status: i64,
    }

    pub struct AppleServerApiCredentials {
        pub key_id: String,
        pub issuer_id: String,
        pub private_key_pem: String,
    }

    /// Revalidates subscription status against Apple App Store Server API (with D1 caching).
    /// Returns `Ok(())` if active/grace, or `Err(reason)` if refunded/revoked/expired.
    pub async fn verify_not_revoked(
        db: &D1Database,
        creds: Option<&AppleServerApiCredentials>,
        required: bool,
        sub_hash: &str,
        bundle_id: &str,
        original_transaction_id: &str,
        environment: &str,
        now_sec: i64,
    ) -> Result<(), String> {
        // 1. Check D1 cache first to avoid hammering Apple API on every exchange.
        if let Ok(Some(cached)) = db
            .prepare("SELECT apple_status, revoked, next_check_at FROM sub_status_cache WHERE sub_hash = ?1")
            .bind(&[sub_hash.into()])
            .map_err(|e| e.to_string())?
            .first::<CachedRow>(None)
            .await
        {
            if cached.next_check_at > now_sec {
                if cached.revoked != 0 || !is_apple_status_entitled(cached.apple_status) {
                    return Err(format!(
                        "subscription is no longer active (Apple status={})",
                        cached.apple_status
                    ));
                }
                return Ok(());
            }
        }

        let Some(creds) = creds else {
            if required {
                return Err(
                    "Apple App Store Server API secrets not configured on Worker".into(),
                );
            }
            return Ok(());
        };

        // 2. Sign short-lived ES256 App Store Server API JWT using Web Crypto.
        let jwt = sign_app_store_server_jwt(creds, bundle_id, now_sec).await?;
        let url = format!(
            "{}/inApps/v1/subscriptions/{}",
            apple_server_api_base(environment),
            original_transaction_id
        );

        let mut headers = Headers::new();
        headers
            .set("Authorization", &format!("Bearer {jwt}"))
            .map_err(|e| format!("header set: {e}"))?;
        headers
            .set("Accept", "application/json")
            .map_err(|e| format!("header set: {e}"))?;

        let mut init = RequestInit::new();
        init.with_method(Method::Get).with_headers(headers);
        let req = Request::new_with_init(&url, &init).map_err(|e| format!("req build: {e}"))?;
        let mut resp = Fetch::Request(req)
            .send()
            .await
            .map_err(|e| format!("Apple Server API fetch failed: {e}"))?;

        let status_code = resp.status_code();
        if status_code == 404 {
            // Subscription not found on Apple servers -> reject.
            cache_status(db, sub_hash, environment, STATUS_EXPIRED, true, now_sec).await;
            return Err("subscription not found in Apple App Store Server API".into());
        }
        if status_code >= 400 && status_code < 500 {
            let body = resp.text().await.unwrap_or_default();
            return Err(format!(
                "Apple Server API rejected subscription verification (HTTP {status_code}): {body}"
            ));
        }
        if status_code < 200 || status_code >= 300 {
            let body = resp.text().await.unwrap_or_default();
            if required {
                return Err(format!(
                    "Apple Server API returned HTTP {status_code}: {body}"
                ));
            }
            return Ok(());
        }

        let parsed: StatusResponse = resp
            .json()
            .await
            .map_err(|e| format!("Apple Server API JSON decode failed: {e}"))?;

        // Find matching transaction status (prefer exact originalTransactionId match).
        let mut matched_status: Option<i64> = None;
        for group in &parsed.data {
            for item in &group.last_transactions {
                if item.original_transaction_id == original_transaction_id {
                    matched_status = Some(item.status);
                    break;
                }
                if matched_status.is_none() {
                    matched_status = Some(item.status);
                }
            }
        }

        let apple_status = matched_status.unwrap_or(STATUS_EXPIRED);
        let revoked = apple_status == STATUS_REVOKED;
        cache_status(db, sub_hash, environment, apple_status, revoked, now_sec).await;

        if revoked {
            return Err("subscription was refunded or revoked by Apple".into());
        }
        if !is_apple_status_entitled(apple_status) {
            return Err(format!(
                "subscription is not active (Apple status={apple_status})"
            ));
        }
        Ok(())
    }

    async fn cache_status(
        db: &D1Database,
        sub_hash: &str,
        environment: &str,
        apple_status: i64,
        revoked: bool,
        now_sec: i64,
    ) {
        let ttl = if !revoked && is_apple_status_entitled(apple_status) {
            CACHE_TTL_ACTIVE_SEC
        } else {
            CACHE_TTL_INACTIVE_SEC
        };
        let next_check = now_sec + ttl;
        if let Ok(stmt) = db
            .prepare(
                "INSERT INTO sub_status_cache (sub_hash, environment, apple_status, revoked, expires_at_ms, checked_at, next_check_at)
                 VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6)
                 ON CONFLICT(sub_hash) DO UPDATE SET
                   environment = excluded.environment,
                   apple_status = excluded.apple_status,
                   revoked = excluded.revoked,
                   checked_at = excluded.checked_at,
                   next_check_at = excluded.next_check_at",
            )
            .bind(&[
                sub_hash.into(),
                environment.into(),
                (apple_status as f64).into(),
                (if revoked { 1.0 } else { 0.0 }).into(),
                (now_sec as f64).into(),
                (next_check as f64).into(),
            ])
        {
            let _ = stmt.run().await;
        }
    }

    async fn sign_app_store_server_jwt(
        creds: &AppleServerApiCredentials,
        bundle_id: &str,
        now_sec: i64,
    ) -> Result<String, String> {
        let header = serde_json::json!({
            "alg": "ES256",
            "kid": creds.key_id,
            "typ": "JWT",
        });
        let payload = serde_json::json!({
            "iss": creds.issuer_id,
            "iat": now_sec,
            "exp": now_sec + 300,
            "aud": "appstoreconnect-v1",
            "bid": bundle_id,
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apple_status_entitlement_rules() {
        assert!(is_apple_status_entitled(STATUS_ACTIVE));
        assert!(is_apple_status_entitled(STATUS_GRACE_PERIOD));
        assert!(!is_apple_status_entitled(STATUS_EXPIRED));
        assert!(!is_apple_status_entitled(STATUS_BILLING_RETRY));
        assert!(!is_apple_status_entitled(STATUS_REVOKED));
    }
}
