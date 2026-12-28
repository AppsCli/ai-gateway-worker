-- Anonymous anti-abuse & caching tables for AppsCli AI Gateway.
-- Zero user accounts, zero emails, zero PII.
-- All subscription keys are SHA-256 hashes of (app_id + ":" + originalTransactionId),
-- so iOS, iPadOS, and macOS under Universal Purchase share ONE 50/day quota!

-- 1. Shared daily & per-minute quota per subscription (iOS + macOS share the same sub_hash)
CREATE TABLE IF NOT EXISTS daily_quota (
  sub_hash      TEXT    NOT NULL,
  utc_day       TEXT    NOT NULL,  -- YYYY-MM-DD (UTC)
  req_count     INTEGER NOT NULL DEFAULT 0,
  est_tokens    INTEGER NOT NULL DEFAULT 0,
  minute_bucket INTEGER NOT NULL DEFAULT 0,  -- unix_sec / 60
  minute_count  INTEGER NOT NULL DEFAULT 0,
  updated_at    INTEGER NOT NULL,
  PRIMARY KEY (sub_hash, utc_day)
);

CREATE INDEX IF NOT EXISTS idx_daily_quota_updated ON daily_quota (updated_at);

-- 2. App Store Server API subscription status cache (anti-refund / anti-revocation)
CREATE TABLE IF NOT EXISTS sub_status_cache (
  sub_hash          TEXT    NOT NULL PRIMARY KEY,
  environment       TEXT    NOT NULL,  -- 'Production' | 'Sandbox'
  apple_status      INTEGER NOT NULL,  -- 1=Active, 2=Expired, 3=BillingRetry, 4=Grace, 5=Revoked
  revoked           INTEGER NOT NULL DEFAULT 0,
  expires_at_ms     INTEGER NOT NULL DEFAULT 0,
  checked_at        INTEGER NOT NULL,
  next_check_at     INTEGER NOT NULL
);

-- 3. Apple App Attest (DCAppAttestService) registered hardware keys
CREATE TABLE IF NOT EXISTS app_attest_keys (
  key_id            TEXT    NOT NULL PRIMARY KEY,
  bundle_id         TEXT    NOT NULL,
  environment       TEXT    NOT NULL,  -- 'production' | 'development'
  public_key_uncomp TEXT    NOT NULL,  -- hex-encoded 65-byte uncompressed P-256 point (0x04 || X || Y)
  sign_count        INTEGER NOT NULL DEFAULT 0,
  created_at        INTEGER NOT NULL,
  last_used_at      INTEGER NOT NULL
);

-- 4. One-time short-lived auth challenges (prevents replay attacks)
CREATE TABLE IF NOT EXISTS auth_challenges (
  nonce             TEXT    NOT NULL PRIMARY KEY,
  purpose           TEXT    NOT NULL,  -- 'attest' | 'exchange' | 'generate'
  expires_at        INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_challenges_exp ON auth_challenges (expires_at);

-- 5. Global daily circuit breaker across all apps (protects upstream API budget)
CREATE TABLE IF NOT EXISTS global_daily_usage (
  utc_day           TEXT    NOT NULL PRIMARY KEY,
  req_count         INTEGER NOT NULL DEFAULT 0,
  est_tokens        INTEGER NOT NULL DEFAULT 0,
  updated_at        INTEGER NOT NULL
);
