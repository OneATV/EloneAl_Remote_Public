ALTER TABLE quick_devices DROP INDEX idx_quick_devices_expires, DROP COLUMN expires_at;
DELETE FROM schema_migrations WHERE version = '0004_quick_device_expiry';
