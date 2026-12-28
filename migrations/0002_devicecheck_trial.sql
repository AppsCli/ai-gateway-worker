-- Migration 0002: Anti-abuse guards for 3-time lifetime free trial (Apple DeviceCheck 2-bit).
-- Zero user accounts, zero PII.
-- Hardware enforcement lives on Apple's DeviceCheck servers (2 bits per physical device,
-- survives uninstall, reinstall, and factory reset). These D1 tables add global daily
-- cost capping and per-IP LAN-farm protection.

CREATE TABLE IF NOT EXISTS global_trial_daily_usage (
  utc_day       TEXT    NOT NULL PRIMARY KEY,
  req_count     INTEGER NOT NULL DEFAULT 0,
  updated_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS trial_ip_daily_usage (
  ip_day_hash   TEXT    NOT NULL PRIMARY KEY,  -- sha256(ip + ":" + utc_day)
  req_count     INTEGER NOT NULL DEFAULT 0,
  updated_at    INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_trial_ip_updated ON trial_ip_daily_usage (updated_at);
