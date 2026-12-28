pub mod app_attest;
pub mod apple_jws;
pub mod apple_server_api;
pub mod apps;
pub mod crypto;
pub mod device_check;
pub mod quota;
pub mod session;
pub mod upstream;

#[cfg(target_arch = "wasm32")]
mod worker_entry {
    use serde::{Deserialize, Serialize};
    use worker::*;

    use crate::app_attest::{verify_assertion, verify_attestation_object};
    use crate::apple_jws::verify_storekit_jws;
    use crate::apple_server_api::wasm::{verify_not_revoked, AppleServerApiCredentials};
    use crate::apps::{find_app_by_id, APP_REGISTRY};
    use crate::crypto::{b64url_encode, sha256_hex};
    use crate::device_check::wasm::{
        check_and_consume_trial_guards, query_device_trial, update_device_trial,
        DeviceCheckCredentials,
    };
    use crate::device_check::LIFETIME_FREE_TRIAL_LIMIT;
    use crate::quota::wasm::{check_and_consume, peek_quota};
    use crate::quota::QuotaPolicy;
    use crate::session::{
        mint_session_token, verify_session_token, SessionClaims, SESSION_TTL_SECONDS,
    };
    use crate::upstream::{build_upstream_payload, GenerateRequest};

    fn default_purpose() -> String {
        "exchange".into()
    }

    #[derive(Deserialize)]
    struct AttestRequest {
        app_id: String,
        key_id: String,
        challenge: String,
        attestation_object: String,
    }

    #[derive(Deserialize)]
    struct ExchangeRequest {
        app_id: String,
        jws: String,
        #[serde(default)]
        key_id: Option<String>,
        #[serde(default)]
        challenge: Option<String>,
        #[serde(default)]
        assertion: Option<String>,
    }

    #[derive(Deserialize)]
    struct TrialStatusRequest {
        app_id: String,
        device_token: String,
    }

    #[derive(Deserialize)]
    struct TrialGenerateRequest {
        app_id: String,
        device_token: String,
        #[serde(default)]
        key_id: Option<String>,
        #[serde(default)]
        challenge: Option<String>,
        #[serde(default)]
        assertion: Option<String>,
        #[serde(flatten)]
        generate: GenerateRequest,
    }

    #[derive(Deserialize)]
    struct StoredAttestKey {
        bundle_id: String,
        public_key_uncomp: String,
        sign_count: i64,
    }

    #[derive(Deserialize)]
    struct ChallengeRow {
        purpose: String,
        expires_at: i64,
    }

    #[derive(Serialize)]
    struct ErrorBody {
        error: String,
        code: String,
    }

    #[event(fetch)]
    async fn main(req: Request, env: Env, _ctx: Context) -> Result<Response> {
        let router = Router::new();
        router
            .get("/health", |_req, _ctx| {
                let apps: Vec<&str> = APP_REGISTRY.iter().map(|a| a.app_id).collect();
                json_response(
                    200,
                    &serde_json::json!({
                        "status": "ok",
                        "service": "appscli-ai-gateway",
                        "apps": apps,
                    }),
                )
            })
            .get_async("/v1/auth/challenge", handle_challenge)
            .post_async("/v1/auth/attest", handle_attest)
            .post_async("/v1/auth/exchange", handle_exchange)
            .get_async("/v1/ai/quota", handle_quota)
            .post_async("/v1/ai/generate", handle_generate)
            .post_async("/v1/ai/trial/status", handle_trial_status)
            .post_async("/v1/ai/trial", handle_trial_generate)
            .run(req, env)
            .await
    }

    fn now_ms() -> u64 {
        js_sys::Date::now() as u64
    }

    fn env_str(env: &Env, name: &str, default: &str) -> String {
        env.var(name)
            .map(|v| v.to_string())
            .unwrap_or_else(|_| default.to_string())
    }

    fn env_u32(env: &Env, name: &str, default: u32) -> u32 {
        env_str(env, name, "")
            .trim()
            .parse::<u32>()
            .unwrap_or(default)
    }

    fn env_u64(env: &Env, name: &str, default: u64) -> u64 {
        env_str(env, name, "")
            .trim()
            .parse::<u64>()
            .unwrap_or(default)
    }

    fn quota_policy(env: &Env) -> QuotaPolicy {
        QuotaPolicy {
            prod_daily_limit: env_u32(env, "DAILY_QUOTA_PROD", 50),
            unattested_prod_daily_limit: env_u32(env, "DAILY_QUOTA_UNATTESTED_PROD", 25),
            sandbox_daily_limit: env_u32(env, "DAILY_QUOTA_SANDBOX", 15),
            rpm_limit: env_u32(env, "RPM_LIMIT_PER_SUB", 6),
            global_daily_token_cap: env_u64(env, "GLOBAL_DAILY_TOKEN_CAP", 20_000_000),
        }
    }

    fn apple_server_creds(env: &Env) -> Option<AppleServerApiCredentials> {
        let key_id = env.secret("APPLE_IAP_KEY_ID").ok()?.to_string();
        let issuer_id = env.secret("APPLE_IAP_ISSUER_ID").ok()?.to_string();
        let private_key_pem = env.secret("APPLE_IAP_PRIVATE_KEY_PEM").ok()?.to_string();
        if key_id.trim().is_empty()
            || issuer_id.trim().is_empty()
            || private_key_pem.trim().is_empty()
        {
            return None;
        }
        Some(AppleServerApiCredentials {
            key_id: key_id.trim().to_string(),
            issuer_id: issuer_id.trim().to_string(),
            private_key_pem,
        })
    }

    fn devicecheck_creds(env: &Env) -> Option<DeviceCheckCredentials> {
        let team_id = env_str(env, "APPLE_TEAM_ID", "2R74CQ6MD7");
        let key_id = env.secret("APPLE_DEVICECHECK_KEY_ID").ok()?.to_string();
        let private_key_pem = env
            .secret("APPLE_DEVICECHECK_PRIVATE_KEY_PEM")
            .ok()?
            .to_string();
        if key_id.trim().is_empty() || private_key_pem.trim().is_empty() {
            return None;
        }
        Some(DeviceCheckCredentials {
            team_id: team_id.trim().to_string(),
            key_id: key_id.trim().to_string(),
            private_key_pem,
        })
    }

    fn json_response<T: Serialize>(status: u16, body: &T) -> Result<Response> {
        let mut resp = Response::from_json(body)?;
        resp = resp.with_status(status);
        let headers = resp.headers_mut();
        headers.set("Cache-Control", "no-store")?;
        headers.set("X-Content-Type-Options", "nosniff")?;
        Ok(resp)
    }

    fn err_response(status: u16, code: &str, msg: impl Into<String>) -> Result<Response> {
        json_response(
            status,
            &ErrorBody {
                error: msg.into(),
                code: code.to_string(),
            },
        )
    }

    fn generate_nonce() -> String {
        let mut buf = [0u8; 24];
        let _ = getrandom::getrandom(&mut buf);
        b64url_encode(&buf)
    }

    async fn consume_challenge(
        db: &D1Database,
        nonce: &str,
        expected_purpose: &str,
        now_sec: i64,
    ) -> std::result::Result<(), String> {
        let row = db
            .prepare("SELECT purpose, expires_at FROM auth_challenges WHERE nonce = ?1")
            .bind(&[nonce.into()])
            .map_err(|e| e.to_string())?
            .first::<ChallengeRow>(None)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "challenge not found or already consumed".to_string())?;

        // Delete immediately so each challenge is strictly single-use.
        if let Ok(stmt) = db
            .prepare("DELETE FROM auth_challenges WHERE nonce = ?1")
            .bind(&[nonce.into()])
        {
            let _ = stmt.run().await;
        }

        if row.expires_at <= now_sec {
            return Err("challenge expired".into());
        }
        if row.purpose != expected_purpose {
            return Err("challenge purpose mismatch".into());
        }
        Ok(())
    }

    /// `GET /v1/auth/challenge?purpose=attest|exchange`
    async fn handle_challenge(req: Request, ctx: RouteContext<()>) -> Result<Response> {
        let url = req.url()?;
        let purpose = url
            .query_pairs()
            .find(|(k, _)| k == "purpose")
            .map(|(_, v)| v.to_string())
            .unwrap_or_else(default_purpose);
        if purpose != "attest" && purpose != "exchange" && purpose != "trial" {
            return err_response(
                400,
                "invalid_purpose",
                "purpose must be attest, exchange, or trial",
            );
        }
        let db = ctx.env.d1("DB")?;
        let now_sec = (now_ms() / 1000) as i64;
        let expires_at = now_sec + 300; // 5 minutes
        let nonce = generate_nonce();

        // Best-effort cleanup of expired nonces.
        if let Ok(stmt) = db
            .prepare("DELETE FROM auth_challenges WHERE expires_at < ?1")
            .bind(&[(now_sec as f64).into()])
        {
            let _ = stmt.run().await;
        }

        db.prepare("INSERT INTO auth_challenges (nonce, purpose, expires_at) VALUES (?1, ?2, ?3)")
            .bind(&[nonce.clone().into(), purpose.clone().into(), (expires_at as f64).into()])?
            .run()
            .await?;

        json_response(
            200,
            &serde_json::json!({
                "challenge": nonce,
                "purpose": purpose,
                "expires_at": expires_at,
            }),
        )
    }

    /// `POST /v1/auth/attest` — Registers an Apple App Attest hardware public key in D1.
    async fn handle_attest(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
        let body: AttestRequest = match req.json().await {
            Ok(b) => b,
            Err(e) => return err_response(400, "bad_json", format!("invalid JSON: {e}")),
        };
        let Some(app) = find_app_by_id(&body.app_id) else {
            return err_response(400, "unknown_app", "unknown app_id");
        };
        let db = ctx.env.d1("DB")?;
        let now_sec = (now_ms() / 1000) as i64;
        if let Err(e) = consume_challenge(&db, &body.challenge, "attest", now_sec).await {
            return err_response(401, "invalid_challenge", e);
        }

        let team_id = env_str(&ctx.env, "APPLE_TEAM_ID", "2R74CQ6MD7");
        let parsed = match verify_attestation_object(
            &body.key_id,
            &body.attestation_object,
            &body.challenge,
            &team_id,
            app.bundle_id,
            now_sec,
        )
        .await
        {
            Ok(p) => p,
            Err(e) => return err_response(401, "attestation_failed", e),
        };

        let pub_hex = hex::encode(&parsed.public_key_uncompressed);
        db.prepare(
            "INSERT INTO app_attest_keys (key_id, bundle_id, environment, public_key_uncomp, sign_count, created_at, last_used_at)
             VALUES (?1, ?2, ?3, ?4, 0, ?5, ?5)
             ON CONFLICT(key_id) DO UPDATE SET
               public_key_uncomp = excluded.public_key_uncomp,
               last_used_at = excluded.last_used_at",
        )
        .bind(&[
            body.key_id.clone().into(),
            app.bundle_id.into(),
            parsed.environment.clone().into(),
            pub_hex.into(),
            (now_sec as f64).into(),
        ])?
        .run()
        .await?;

        json_response(
            200,
            &serde_json::json!({
                "attested": true,
                "key_id": body.key_id,
                "environment": parsed.environment,
            }),
        )
    }

    /// `POST /v1/auth/exchange` — Verifies StoreKit 2 JWS (+ App Attest + App Store Server API)
    /// and returns a short-lived HMAC-SHA256 session token plus current shared iOS+macOS quota.
    async fn handle_exchange(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
        let body: ExchangeRequest = match req.json().await {
            Ok(b) => b,
            Err(e) => return err_response(400, "bad_json", format!("invalid JSON: {e}")),
        };
        let Some(app) = find_app_by_id(&body.app_id) else {
            return err_response(400, "unknown_app", "unknown app_id");
        };

        let now = now_ms();
        let now_sec = now / 1000;
        let db = ctx.env.d1("DB")?;

        // 1. Cryptographically verify Apple StoreKit 2 JWS (Apple Root CA - G3 x5c + ES256).
        let entitlement = match verify_storekit_jws(&body.jws, app.app_id, now).await {
            Ok(e) => e,
            Err(e) => return err_response(401, "invalid_entitlement", e),
        };

        // 2. Verify Apple App Store Server API revocation/refund status (cached 6h/24h in D1).
        let server_api_required =
            env_str(&ctx.env, "APPLE_SERVER_API_REQUIRED", "false").eq_ignore_ascii_case("true");
        let creds = apple_server_creds(&ctx.env);
        if let Err(e) = verify_not_revoked(
            &db,
            creds.as_ref(),
            server_api_required,
            &entitlement.sub_hash,
            app.bundle_id,
            &entitlement.original_transaction_id,
            &entitlement.environment,
            now_sec as i64,
        )
        .await
        {
            return err_response(403, "subscription_revoked", e);
        }

        // 3. Verify Apple App Attest assertion (when provided or required by APP_ATTEST_MODE).
        let attest_mode = env_str(&ctx.env, "APP_ATTEST_MODE", "preferred");
        let team_id = env_str(&ctx.env, "APPLE_TEAM_ID", "2R74CQ6MD7");
        let mut attested = false;
        let mut bound_key_id: Option<String> = None;

        if attest_mode != "off" {
            if let (Some(key_id), Some(challenge), Some(assertion)) =
                (&body.key_id, &body.challenge, &body.assertion)
            {
                if let Err(e) =
                    consume_challenge(&db, challenge, "exchange", now_sec as i64).await
                {
                    return err_response(401, "invalid_challenge", e);
                }
                let stored = db
                    .prepare("SELECT bundle_id, public_key_uncomp, sign_count FROM app_attest_keys WHERE key_id = ?1")
                    .bind(&[key_id.clone().into()])?
                    .first::<StoredAttestKey>(None)
                    .await?;
                let Some(stored) = stored else {
                    return err_response(401, "unknown_attest_key", "key_id must be attested first");
                };
                if stored.bundle_id != app.bundle_id {
                    return err_response(403, "bundle_mismatch", "attest key bound to another app");
                }
                let pub_bytes = hex::decode(&stored.public_key_uncomp)
                    .map_err(|e| worker::Error::RustError(format!("bad stored pubkey: {e}")))?;
                // Client signs the canonical challenge payload: "<challenge>:<app_id>:<sub_hash>"
                let client_data = format!("{challenge}:{}:{}", app.app_id, entitlement.sub_hash);
                let next_count = match verify_assertion(
                    assertion,
                    client_data.as_bytes(),
                    &pub_bytes,
                    stored.sign_count.max(0) as u32,
                    &team_id,
                    app.bundle_id,
                )
                .await
                {
                    Ok(c) => c,
                    Err(e) => return err_response(401, "assertion_failed", e),
                };

                let _ = db
                    .prepare("UPDATE app_attest_keys SET sign_count = ?1, last_used_at = ?2 WHERE key_id = ?3")
                    .bind(&[(next_count as f64).into(), (now_sec as f64).into(), key_id.clone().into()])?
                    .run()
                    .await;
                attested = true;
                bound_key_id = Some(key_id.clone());
            } else if attest_mode == "strict" && entitlement.environment == "Production" {
                return err_response(
                    401,
                    "attestation_required",
                    "Apple App Attest assertion is required in strict mode",
                );
            }
        }

        // 4. Mint short-lived HMAC-SHA256 session token (15 min TTL).
        let secret = match ctx.env.secret("SESSION_HMAC_SECRET") {
            Ok(s) => s.to_string(),
            Err(_) => {
                return err_response(
                    500,
                    "misconfigured",
                    "SESSION_HMAC_SECRET is not configured",
                )
            }
        };
        let claims = SessionClaims {
            app_id: app.app_id.to_string(),
            bundle_id: app.bundle_id.to_string(),
            sub_hash: entitlement.sub_hash.clone(),
            env: entitlement.environment.clone(),
            tier: entitlement.tier,
            attested,
            key_id: bound_key_id,
            iat: now_sec,
            exp: now_sec + SESSION_TTL_SECONDS,
        };
        let token = match mint_session_token(&claims, secret.as_bytes()) {
            Ok(t) => t,
            Err(e) => return err_response(500, "token_mint_failed", e),
        };

        let policy = quota_policy(&ctx.env);
        let daily_limit = policy.daily_limit_for(&claims.env, claims.attested, &attest_mode);
        let quota = match peek_quota(&db, &claims.sub_hash, daily_limit, policy.rpm_limit, now_sec)
            .await
        {
            Ok(q) => q,
            Err(e) => return err_response(500, "quota_error", e),
        };

        json_response(
            200,
            &serde_json::json!({
                "token": token,
                "expires_at": claims.exp,
                "tier": claims.tier.as_str(),
                "environment": claims.env,
                "attested": claims.attested,
                "quota": quota,
            }),
        )
    }

    fn extract_bearer(req: &Request) -> Option<String> {
        let raw = req.headers().get("Authorization").ok().flatten()?;
        let trimmed = raw.trim();
        trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// `GET /v1/ai/quota` — Returns current shared iOS+macOS daily quota for the active session.
    async fn handle_quota(req: Request, ctx: RouteContext<()>) -> Result<Response> {
        let Some(token) = extract_bearer(&req) else {
            return err_response(401, "missing_token", "Authorization: Bearer token required");
        };
        let secret = ctx.env.secret("SESSION_HMAC_SECRET")?.to_string();
        let now_sec = now_ms() / 1000;
        let claims = match verify_session_token(&token, secret.as_bytes(), now_sec) {
            Ok(c) => c,
            Err(e) => return err_response(401, "invalid_token", e),
        };
        let db = ctx.env.d1("DB")?;
        let policy = quota_policy(&ctx.env);
        let attest_mode = env_str(&ctx.env, "APP_ATTEST_MODE", "preferred");
        let daily_limit = policy.daily_limit_for(&claims.env, claims.attested, &attest_mode);
        match peek_quota(&db, &claims.sub_hash, daily_limit, policy.rpm_limit, now_sec).await {
            Ok(q) => json_response(200, &q),
            Err(e) => err_response(500, "quota_error", e),
        }
    }

    /// `POST /v1/ai/generate` — Task-locked AI generation forwarding to DeepSeek (SSE or JSON).
    async fn handle_generate(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
        let Some(token) = extract_bearer(&req) else {
            return err_response(401, "missing_token", "Authorization: Bearer token required");
        };
        let secret = match ctx.env.secret("SESSION_HMAC_SECRET") {
            Ok(s) => s.to_string(),
            Err(_) => return err_response(500, "misconfigured", "SESSION_HMAC_SECRET missing"),
        };
        let now_sec = now_ms() / 1000;
        let claims = match verify_session_token(&token, secret.as_bytes(), now_sec) {
            Ok(c) => c,
            Err(e) => return err_response(401, "invalid_token", e),
        };
        let Some(app) = find_app_by_id(&claims.app_id) else {
            return err_response(403, "unknown_app", "session app_id not registered");
        };

        let gen_req: GenerateRequest = match req.json().await {
            Ok(r) => r,
            Err(e) => return err_response(400, "bad_json", format!("invalid JSON: {e}")),
        };

        let chat_model = env_str(&ctx.env, "DEEPSEEK_CHAT_MODEL", "deepseek-chat");
        let reasoner_model = env_str(&ctx.env, "DEEPSEEK_REASONER_MODEL", "deepseek-reasoner");
        let is_sandbox = claims.env.eq_ignore_ascii_case("Sandbox");

        let (upstream_payload, est_tokens) = match build_upstream_payload(
            app,
            &gen_req,
            &chat_model,
            &reasoner_model,
            is_sandbox,
        ) {
            Ok(v) => v,
            Err(e) => return err_response(400, "invalid_request", e),
        };

        // Atomically enforce shared iOS + macOS daily quota (50/day Prod, 15/day Sandbox)
        // + per-minute RPM limit + global daily circuit breaker.
        let db = ctx.env.d1("DB")?;
        let policy = quota_policy(&ctx.env);
        let attest_mode = env_str(&ctx.env, "APP_ATTEST_MODE", "preferred");
        let daily_limit = policy.daily_limit_for(&claims.env, claims.attested, &attest_mode);
        let quota = match check_and_consume(
            &db,
            &claims.sub_hash,
            daily_limit,
            policy.rpm_limit,
            policy.global_daily_token_cap,
            est_tokens,
            now_sec,
        )
        .await
        {
            Ok(q) => q,
            Err((status, msg)) => return err_response(status, "quota_exceeded", msg),
        };

        let deepseek_key = match ctx.env.secret("DEEPSEEK_API_KEY") {
            Ok(s) => s.to_string(),
            Err(_) => {
                return err_response(500, "misconfigured", "DEEPSEEK_API_KEY is not configured")
            }
        };
        let base_url = env_str(&ctx.env, "DEEPSEEK_BASE_URL", "https://api.deepseek.com");
        let endpoint = format!("{}/v1/chat/completions", base_url.trim_end_matches('/'));

        let payload_json = serde_json::to_string(&upstream_payload)
            .map_err(|e| worker::Error::RustError(e.to_string()))?;

        let mut upstream_resp =
            post_upstream(&endpoint, &deepseek_key, &payload_json).await;

        // Optional fallback upstream when primary returns 5xx / 429 and fallback secrets exist.
        let should_fallback = match &upstream_resp {
            Ok(r) => r.status_code() >= 500 || r.status_code() == 429,
            Err(_) => true,
        };
        if should_fallback {
            let fb_base = env_str(&ctx.env, "FALLBACK_BASE_URL", "");
            let fb_model = env_str(&ctx.env, "FALLBACK_MODEL", "");
            if !fb_base.trim().is_empty() && !fb_model.trim().is_empty() {
                if let Ok(fb_key) = ctx.env.secret("FALLBACK_API_KEY") {
                    let mut fb_payload = upstream_payload.clone();
                    fb_payload.model = fb_model;
                    if let Ok(fb_json) = serde_json::to_string(&fb_payload) {
                        let fb_endpoint =
                            format!("{}/v1/chat/completions", fb_base.trim_end_matches('/'));
                        upstream_resp =
                            post_upstream(&fb_endpoint, &fb_key.to_string(), &fb_json).await;
                    }
                }
            }
        }

        let mut resp = match upstream_resp {
            Ok(r) => r,
            Err(e) => return err_response(502, "upstream_failed", e),
        };

        if resp.status_code() < 200 || resp.status_code() >= 300 {
            let detail = resp.text().await.unwrap_or_default();
            return err_response(
                502,
                "upstream_error",
                format!("Upstream AI error ({}): {}", resp.status_code(), detail),
            );
        }

        // Attach shared quota headers so iOS/macOS clients update their remaining badge live!
        let headers = resp.headers_mut();
        let _ = headers.set("X-AI-Quota-Limit", &quota.daily_limit.to_string());
        let _ = headers.set("X-AI-Quota-Used", &quota.used_today.to_string());
        let _ = headers.set("X-AI-Quota-Remaining", &quota.remaining_today.to_string());
        let _ = headers.set("X-AI-Quota-Day", &quota.utc_day);
        let _ = headers.set("Cache-Control", "no-store");
        Ok(resp)
    }

    /// `POST /v1/ai/trial/status` — Queries the physical Apple device's 2-bit
    /// lifetime trial counter (0..3) from Apple DeviceCheck without consuming a try.
    async fn handle_trial_status(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
        let body: TrialStatusRequest = match req.json().await {
            Ok(b) => b,
            Err(e) => return err_response(400, "bad_json", format!("invalid JSON: {e}")),
        };
        if find_app_by_id(&body.app_id).is_none() {
            return err_response(400, "unknown_app", "unknown app_id");
        }
        if body.device_token.trim().is_empty() {
            return err_response(400, "missing_device_token", "device_token required");
        }
        let Some(creds) = devicecheck_creds(&ctx.env) else {
            return err_response(
                503,
                "trial_unavailable",
                "Apple DeviceCheck credentials are not configured on Worker",
            );
        };
        let allow_dev =
            env_str(&ctx.env, "ALLOW_DEV_DEVICECHECK", "true").eq_ignore_ascii_case("true");
        match query_device_trial(&creds, &body.device_token, allow_dev, now_ms()).await {
            Ok((bits, _)) => json_response(200, &bits),
            Err((status, msg)) => err_response(status, "devicecheck_failed", msg),
        }
    }

    /// `POST /v1/ai/trial` — Executes 1 of the physical Apple device's 3 lifetime
    /// free AI trial generations, backed by Apple DeviceCheck 2-bit hardware state
    /// (survives app uninstall, reinstall, and factory reset) + optional App Attest
    /// + D1 per-IP and global daily circuit breakers.
    async fn handle_trial_generate(mut req: Request, ctx: RouteContext<()>) -> Result<Response> {
        let client_ip = req
            .headers()
            .get("CF-Connecting-IP")
            .ok()
            .flatten()
            .unwrap_or_else(|| "unknown".into());

        let body: TrialGenerateRequest = match req.json().await {
            Ok(b) => b,
            Err(e) => return err_response(400, "bad_json", format!("invalid JSON: {e}")),
        };
        let Some(app) = find_app_by_id(&body.app_id) else {
            return err_response(400, "unknown_app", "unknown app_id");
        };
        if body.device_token.trim().is_empty() {
            return err_response(400, "missing_device_token", "device_token required");
        }
        let Some(creds) = devicecheck_creds(&ctx.env) else {
            return err_response(
                503,
                "trial_unavailable",
                "Apple DeviceCheck credentials are not configured on Worker",
            );
        };

        let now = now_ms();
        let now_sec = now / 1000;
        let db = ctx.env.d1("DB")?;

        // 1. Verify optional/required App Attest assertion to block non-genuine binaries.
        let attest_mode = env_str(&ctx.env, "APP_ATTEST_MODE", "preferred");
        let team_id = env_str(&ctx.env, "APPLE_TEAM_ID", "2R74CQ6MD7");
        if attest_mode != "off" {
            if let (Some(key_id), Some(challenge), Some(assertion)) =
                (&body.key_id, &body.challenge, &body.assertion)
            {
                if let Err(e) = consume_challenge(&db, challenge, "trial", now_sec as i64).await {
                    return err_response(401, "invalid_challenge", e);
                }
                let stored = db
                    .prepare("SELECT bundle_id, public_key_uncomp, sign_count FROM app_attest_keys WHERE key_id = ?1")
                    .bind(&[key_id.clone().into()])?
                    .first::<StoredAttestKey>(None)
                    .await?;
                let Some(stored) = stored else {
                    return err_response(401, "unknown_attest_key", "key_id must be attested first");
                };
                if stored.bundle_id != app.bundle_id {
                    return err_response(403, "bundle_mismatch", "attest key bound to another app");
                }
                let pub_bytes = hex::decode(&stored.public_key_uncomp)
                    .map_err(|e| worker::Error::RustError(format!("bad stored pubkey: {e}")))?;
                let token_hash = sha256_hex(body.device_token.trim().as_bytes());
                let client_data = format!("{challenge}:{}:trial:{token_hash}", app.app_id);
                let next_count = match verify_assertion(
                    assertion,
                    client_data.as_bytes(),
                    &pub_bytes,
                    stored.sign_count.max(0) as u32,
                    &team_id,
                    app.bundle_id,
                )
                .await
                {
                    Ok(c) => c,
                    Err(e) => return err_response(401, "assertion_failed", e),
                };
                let _ = db
                    .prepare("UPDATE app_attest_keys SET sign_count = ?1, last_used_at = ?2 WHERE key_id = ?3")
                    .bind(&[(next_count as f64).into(), (now_sec as f64).into(), key_id.clone().into()])?
                    .run()
                    .await;
            } else if attest_mode == "strict" {
                return err_response(
                    401,
                    "attestation_required",
                    "Apple App Attest assertion is required for free trials in strict mode",
                );
            }
        }

        // 2. Validate & tightly cap trial input (prompt <= 1000 chars, context <= 16KB, chat model only).
        let mut trial_gen = body.generate.clone();
        trial_gen.history.clear();
        trial_gen.options.prefer_reasoner = false;
        if trial_gen.prompt.trim().chars().count() > 1000 {
            return err_response(400, "prompt_too_long", "free trial prompt max 1000 chars");
        }
        if let Some(ctx_str) = &trial_gen.context {
            if ctx_str.len() > 16 * 1024 {
                return err_response(400, "context_too_large", "free trial context max 16 KB");
            }
        }
        let chat_model = env_str(&ctx.env, "DEEPSEEK_CHAT_MODEL", "deepseek-chat");
        let (mut upstream_payload, _) =
            match build_upstream_payload(app, &trial_gen, &chat_model, &chat_model, true) {
                Ok(v) => v,
                Err(e) => return err_response(400, "invalid_request", e),
            };
        upstream_payload.max_tokens = upstream_payload.max_tokens.min(3072);

        // 3. Query Apple DeviceCheck 2-bit state on Apple's servers.
        let allow_dev =
            env_str(&ctx.env, "ALLOW_DEV_DEVICECHECK", "true").eq_ignore_ascii_case("true");
        let (current_bits, dc_base) =
            match query_device_trial(&creds, &body.device_token, allow_dev, now).await {
                Ok(v) => v,
                Err((status, msg)) => return err_response(status, "devicecheck_failed", msg),
            };
        let Some(next_bits) = current_bits.next_after_use() else {
            return err_response(
                402,
                "trial_exhausted",
                format!(
                    "All {LIFETIME_FREE_TRIAL_LIMIT} lifetime free AI trials on this device have been used. Subscribe to AI Membership for 50 requests/day."
                ),
            );
        };

        // 4. Enforce global daily free-trial cost cap & per-IP daily trial cap in D1.
        let global_trial_cap = env_u32(&ctx.env, "GLOBAL_DAILY_TRIAL_CAP", 300);
        let ip_trial_cap = env_u32(&ctx.env, "TRIAL_IP_DAILY_CAP", 10);
        if let Err((status, msg)) =
            check_and_consume_trial_guards(&db, &client_ip, global_trial_cap, ip_trial_cap, now_sec)
                .await
        {
            return err_response(status, "trial_rate_limited", msg);
        }

        // 5. Atomically increment Apple DeviceCheck 2-bit counter BEFORE calling upstream LLM.
        if let Err((status, msg)) =
            update_device_trial(&creds, dc_base, &body.device_token, next_bits, now_ms()).await
        {
            return err_response(status, "devicecheck_update_failed", msg);
        }

        // 6. Forward to DeepSeek chat model.
        let deepseek_key = match ctx.env.secret("DEEPSEEK_API_KEY") {
            Ok(s) => s.to_string(),
            Err(_) => {
                return err_response(500, "misconfigured", "DEEPSEEK_API_KEY is not configured")
            }
        };
        let base_url = env_str(&ctx.env, "DEEPSEEK_BASE_URL", "https://api.deepseek.com");
        let endpoint = format!("{}/v1/chat/completions", base_url.trim_end_matches('/'));
        let payload_json = serde_json::to_string(&upstream_payload)
            .map_err(|e| worker::Error::RustError(e.to_string()))?;

        let mut resp = match post_upstream(&endpoint, &deepseek_key, &payload_json).await {
            Ok(r) => r,
            Err(e) => return err_response(502, "upstream_failed", e),
        };
        if resp.status_code() < 200 || resp.status_code() >= 300 {
            let detail = resp.text().await.unwrap_or_default();
            return err_response(
                502,
                "upstream_error",
                format!("Upstream AI error ({}): {}", resp.status_code(), detail),
            );
        }

        let headers = resp.headers_mut();
        let _ = headers.set("X-AI-Trial-Limit", &next_bits.limit.to_string());
        let _ = headers.set("X-AI-Trial-Used", &next_bits.used.to_string());
        let _ = headers.set("X-AI-Trial-Remaining", &next_bits.remaining.to_string());
        let _ = headers.set("Cache-Control", "no-store");
        Ok(resp)
    }

    async fn post_upstream(
        endpoint: &str,
        api_key: &str,
        body_json: &str,
    ) -> std::result::Result<Response, String> {
        let mut headers = Headers::new();
        headers
            .set("Authorization", &format!("Bearer {}", api_key.trim()))
            .map_err(|e| e.to_string())?;
        headers
            .set("Content-Type", "application/json")
            .map_err(|e| e.to_string())?;

        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(wasm_bindgen::JsValue::from_str(body_json)));

        let req = Request::new_with_init(endpoint, &init).map_err(|e| e.to_string())?;
        Fetch::Request(req).send().await.map_err(|e| e.to_string())
    }
}
