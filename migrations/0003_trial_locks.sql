-- Migration 0003: Short-lived atomic in-flight lock for DeviceCheck free trials.
-- Prevents concurrent TOCTOU races where parallel requests with the same
-- device_token or App Attest key_id read the same Apple 2-bit counter before
-- Apple's update_two_bits call completes.

CREATE TABLE IF NOT EXISTS trial_inflight_locks (
  lock_key    TEXT    NOT NULL PRIMARY KEY,
  expires_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_trial_inflight_locks_exp ON trial_inflight_locks (expires_at);
