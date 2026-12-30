use serde::Serialize;

/// Daily shared quota status returned to the client (shared across iOS + iPadOS + macOS).
#[derive(Debug, Clone, Serialize)]
pub struct QuotaSnapshot {
    pub utc_day: String,
    pub daily_limit: u32,
    pub used_today: u32,
    pub remaining_today: u32,
    pub rpm_limit: u32,
    pub shared_across_apple_devices: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct QuotaPolicy {
    pub prod_daily_limit: u32,
    pub unattested_prod_daily_limit: u32,
    pub sandbox_daily_limit: u32,
    pub rpm_limit: u32,
    pub global_daily_token_cap: u64,
}

impl QuotaPolicy {
    /// Resolves the shared daily limit for a session.
    /// iPhone, iPad, and macOS share ONE counter keyed by `sub_hash`
    /// (`sha256(app_id + ":" + originalTransactionId)`), so total daily usage
    /// across all of a user's Apple devices NEVER exceeds `daily_limit` (50/day).
    pub fn daily_limit_for(&self, env: &str, attested: bool, attest_mode: &str) -> u32 {
        if env.eq_ignore_ascii_case("Sandbox") {
            return self.sandbox_daily_limit;
        }
        if !attested && attest_mode == "preferred" {
            return self.unattested_prod_daily_limit.min(self.prod_daily_limit);
        }
        self.prod_daily_limit
    }
}

/// Formats a Unix timestamp (seconds) into UTC calendar day `YYYY-MM-DD`.
pub fn utc_day_string(now_sec: u64) -> String {
    // Civil-from-days algorithm (Howard Hinnant), zero external datetime crate needed.
    let days = (now_sec / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

#[cfg(target_arch = "wasm32")]
pub mod wasm {
    use super::*;
    use serde::Deserialize;
    use worker::D1Database;

    #[derive(Debug, Deserialize)]
    struct QuotaRow {
        req_count: i64,
        minute_bucket: i64,
        minute_count: i64,
    }

    #[derive(Debug, Deserialize)]
    struct GlobalRow {
        est_tokens: i64,
    }

    /// Reads current shared daily quota without consuming a request.
    pub async fn peek_quota(
        db: &D1Database,
        sub_hash: &str,
        daily_limit: u32,
        rpm_limit: u32,
        now_sec: u64,
    ) -> Result<QuotaSnapshot, String> {
        let day = utc_day_string(now_sec);
        let row = db
            .prepare("SELECT req_count, minute_bucket, minute_count FROM daily_quota WHERE sub_hash = ?1 AND utc_day = ?2")
            .bind(&[sub_hash.into(), day.clone().into()])
            .map_err(|e| format!("quota query bind: {e}"))?
            .first::<QuotaRow>(None)
            .await
            .map_err(|e| format!("quota query: {e}"))?;

        let used = row.map(|r| r.req_count.max(0) as u32).unwrap_or(0);
        Ok(QuotaSnapshot {
            utc_day: day,
            daily_limit,
            used_today: used,
            remaining_today: daily_limit.saturating_sub(used),
            rpm_limit,
            shared_across_apple_devices: true,
        })
    }

    /// Atomically checks global circuit breaker, per-minute RPM burst limit, and
    /// shared daily quota, then consumes 1 request for `(sub_hash, utc_day)`.
    pub async fn check_and_consume(
        db: &D1Database,
        sub_hash: &str,
        daily_limit: u32,
        rpm_limit: u32,
        global_token_cap: u64,
        est_tokens_reserve: u64,
        now_sec: u64,
    ) -> Result<QuotaSnapshot, (u16, String)> {
        let day = utc_day_string(now_sec);
        let minute_bucket = (now_sec / 60) as i64;

        // 1. Check global daily token circuit breaker first.
        if global_token_cap > 0 {
            if let Ok(Some(g)) = db
                .prepare("SELECT est_tokens FROM global_daily_usage WHERE utc_day = ?1")
                .bind(&[day.clone().into()])
                .map_err(|e| (500, format!("global quota bind: {e}")))?
                .first::<GlobalRow>(None)
                .await
            {
                if (g.est_tokens.max(0) as u64) >= global_token_cap {
                    return Err((
                        503,
                        "AI service has reached its daily global capacity. Please try again tomorrow (UTC).".into(),
                    ));
                }
            }
        }

        // 2. Read current subscription usage for today (shared across iOS + macOS!).
        let existing = db
            .prepare("SELECT req_count, minute_bucket, minute_count FROM daily_quota WHERE sub_hash = ?1 AND utc_day = ?2")
            .bind(&[sub_hash.into(), day.clone().into()])
            .map_err(|e| (500, format!("quota bind: {e}")))?
            .first::<QuotaRow>(None)
            .await
            .map_err(|e| (500, format!("quota read: {e}")))?;

        let (cur_day, cur_min) = match existing {
            Some(r) => {
                let min_cnt = if r.minute_bucket == minute_bucket {
                    r.minute_count.max(0) as u32
                } else {
                    0
                };
                (r.req_count.max(0) as u32, min_cnt)
            }
            None => (0, 0),
        };

        if cur_day >= daily_limit {
            return Err((
                429,
                format!(
                    "Daily AI quota reached ({cur_day}/{daily_limit}, shared across your iPhone, iPad, and Mac). Resets at 00:00 UTC."
                ),
            ));
        }
        if cur_min >= rpm_limit {
            return Err((
                429,
                format!("Too many requests ({rpm_limit}/min). Please wait a moment."),
            ));
        }

        // 3. Atomic conditional UPSERT so concurrent iOS + macOS taps cannot bypass 50/day.
        let res = db
            .prepare(
                "INSERT INTO daily_quota (sub_hash, utc_day, req_count, est_tokens, minute_bucket, minute_count, updated_at)
                 VALUES (?1, ?2, 1, ?3, ?4, 1, ?5)
                 ON CONFLICT(sub_hash, utc_day) DO UPDATE SET
                   req_count = req_count + 1,
                   est_tokens = est_tokens + excluded.est_tokens,
                   minute_count = CASE
                     WHEN daily_quota.minute_bucket = excluded.minute_bucket
                       THEN daily_quota.minute_count + 1
                     ELSE 1
                   END,
                   minute_bucket = excluded.minute_bucket,
                   updated_at = excluded.updated_at
                 WHERE daily_quota.req_count < ?6
                   AND (daily_quota.minute_bucket != excluded.minute_bucket OR daily_quota.minute_count < ?7)",
            )
            .bind(&[
                sub_hash.into(),
                day.clone().into(),
                (est_tokens_reserve as f64).into(),
                (minute_bucket as f64).into(),
                (now_sec as f64).into(),
                (daily_limit as f64).into(),
                (rpm_limit as f64).into(),
            ])
            .map_err(|e| (500, format!("quota upsert bind: {e}")))?
            .run()
            .await
            .map_err(|e| (500, format!("quota upsert run: {e}")))?;

        let changes = res
            .meta()
            .ok()
            .flatten()
            .and_then(|m| m.changes)
            .unwrap_or(0);
        if changes == 0 {
            return Err((
                429,
                format!(
                    "Daily AI quota ({daily_limit}/day shared across Apple devices) or rate limit reached."
                ),
            ));
        }

        // 4. Increment global daily usage counter (best-effort).
        if let Ok(stmt) = db
            .prepare(
                "INSERT INTO global_daily_usage (utc_day, req_count, est_tokens, updated_at)
                 VALUES (?1, 1, ?2, ?3)
                 ON CONFLICT(utc_day) DO UPDATE SET
                   req_count = req_count + 1,
                   est_tokens = est_tokens + excluded.est_tokens,
                   updated_at = excluded.updated_at",
            )
            .bind(&[
                day.clone().into(),
                (est_tokens_reserve as f64).into(),
                (now_sec as f64).into(),
            ])
        {
            let _ = stmt.run().await;
        }

        let used = cur_day + 1;
        Ok(QuotaSnapshot {
            utc_day: day,
            daily_limit,
            used_today: used,
            remaining_today: daily_limit.saturating_sub(used),
            rpm_limit,
            shared_across_apple_devices: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_day_formats_correctly() {
        assert_eq!(utc_day_string(0), "1970-01-01");
        // 2026-12-28T00:00:00Z = 1798416000
        assert_eq!(utc_day_string(1_798_416_000), "2026-12-28");
    }

    #[test]
    fn quota_policy_caps_sandbox_and_unattested() {
        let p = QuotaPolicy {
            prod_daily_limit: 50,
            unattested_prod_daily_limit: 25,
            sandbox_daily_limit: 200,
            rpm_limit: 6,
            global_daily_token_cap: 1_000_000_000,
        };
        assert_eq!(p.daily_limit_for("Production", true, "preferred"), 50);
        assert_eq!(p.daily_limit_for("Production", false, "preferred"), 25);
        assert_eq!(p.daily_limit_for("Sandbox", false, "preferred"), 200);
        assert_eq!(p.daily_limit_for("Sandbox", true, "strict"), 200);
    }
}
