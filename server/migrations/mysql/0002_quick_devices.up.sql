-- Separate registry for one-time remote support, without an organization account.
-- No endpoint is exposed by this migration. Public ID is NOT an auth secret.
-- Must be applied after 0001_foundation, only once.
CREATE TABLE quick_devices (
  public_device_id CHAR(9) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  identity_public_key VARBINARY(32) NOT NULL,
  status VARCHAR(16) NOT NULL DEFAULT 'active',
  created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  last_seen_at DATETIME(6) NULL,
  PRIMARY KEY (public_device_id),
  UNIQUE KEY uq_quick_devices_identity_public_key (identity_public_key),
  CONSTRAINT chk_quick_devices_status CHECK (status IN ('active', 'revoked')),
  CONSTRAINT chk_quick_devices_key_size CHECK (OCTET_LENGTH(identity_public_key) = 32)
) ENGINE=InnoDB;

INSERT INTO schema_migrations (version, description)
VALUES ('0002_quick_devices', 'Permanent public IDs and device public keys for quick support');
