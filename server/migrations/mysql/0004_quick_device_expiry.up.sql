-- Temporary Host-only IDs expire seven days after first registration.
-- Existing operator IDs remain permanent (NULL expiration).
ALTER TABLE quick_devices ADD COLUMN expires_at DATETIME(6) NULL DEFAULT NULL,
  ADD INDEX idx_quick_devices_expires (expires_at);
INSERT INTO schema_migrations (version, description) VALUES ('0004_quick_device_expiry', 'Seven-day temporary Host device IDs');
