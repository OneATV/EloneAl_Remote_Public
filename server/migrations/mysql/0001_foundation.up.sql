-- EloneAl Remote / MySQL 8.4 LTS / initial foundation migration.
-- Run ONCE on a new, dedicated database. DDL is not one atomic transaction.
-- UUIDs are canonical 16-byte binary values assigned by the application.

CREATE TABLE schema_migrations (
  version VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  description VARCHAR(255) NOT NULL,
  applied_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (version)
) ENGINE=InnoDB;

CREATE TABLE organizations (
  id BINARY(16) NOT NULL,
  name VARCHAR(190) NOT NULL,
  status VARCHAR(24) NOT NULL DEFAULT 'active',
  created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id),
  CONSTRAINT chk_organizations_status CHECK (status IN ('active', 'suspended'))
) ENGINE=InnoDB;

CREATE TABLE users (
  id BINARY(16) NOT NULL,
  organization_id BINARY(16) NOT NULL,
  -- Caller must normalize login (e.g. lowercase email) before writing.
  login_canonical VARCHAR(190) COLLATE utf8mb4_0900_bin NOT NULL,
  password_hash VARBINARY(255) NULL,
  status VARCHAR(24) NOT NULL DEFAULT 'active',
  created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id),
  UNIQUE KEY uq_users_org_login (organization_id, login_canonical),
  UNIQUE KEY uq_users_org_id (organization_id, id),
  CONSTRAINT fk_users_org FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE RESTRICT,
  CONSTRAINT chk_users_status CHECK (status IN ('active', 'suspended', 'disabled'))
) ENGINE=InnoDB;

CREATE TABLE devices (
  id BINARY(16) NOT NULL,
  organization_id BINARY(16) NOT NULL,
  public_device_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  identity_key_fingerprint BINARY(32) NOT NULL,
  status VARCHAR(24) NOT NULL DEFAULT 'pending',
  last_seen_at DATETIME(6) NULL,
  created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id),
  UNIQUE KEY uq_devices_public_id (public_device_id),
  UNIQUE KEY uq_devices_org_id (organization_id, id),
  KEY ix_devices_org_status (organization_id, status),
  CONSTRAINT fk_devices_org FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE RESTRICT,
  CONSTRAINT chk_devices_status CHECK (status IN ('pending', 'active', 'revoked', 'disabled'))
) ENGINE=InnoDB;

CREATE TABLE audit_events (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  organization_id BINARY(16) NOT NULL,
  actor_user_id BINARY(16) NULL,
  event_type VARCHAR(96) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  decision VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  request_id BINARY(16) NULL,
  details JSON NOT NULL,
  occurred_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id),
  KEY ix_audit_org_time (organization_id, occurred_at, id),
  KEY ix_audit_request (request_id),
  CONSTRAINT fk_audit_org FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE RESTRICT,
  CONSTRAINT fk_audit_actor_tenant FOREIGN KEY (organization_id, actor_user_id)
    REFERENCES users(organization_id, id) ON DELETE RESTRICT
) ENGINE=InnoDB;

INSERT INTO schema_migrations (version, description)
VALUES ('0001_foundation', 'Initial MySQL tenant, user, device and audit storage');
