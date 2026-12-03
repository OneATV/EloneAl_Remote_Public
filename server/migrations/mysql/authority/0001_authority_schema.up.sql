-- EloneAl Remote / MySQL 8.4 LTS / Authority schema.
-- Reconstructed from the live schema-only snapshot of 2026-12-03.
-- NEW EMPTY eloneal_authority database ONLY. Never apply to an existing installation.
-- Deliberately: no DROP TABLE, no foreign_key_checks=0, no device/session data,
-- no implicit activation. Create the database and least-privilege accounts separately.
-- Dependency order: meta -> installations -> enrollment -> requests -> audit.

CREATE TABLE session_meta (
  deployment_id BINARY(32) NOT NULL,
  epoch BIGINT UNSIGNED NOT NULL,
  policy_revision BIGINT UNSIGNED NOT NULL,
  quarantined TINYINT UNSIGNED NOT NULL DEFAULT '1',
  PRIMARY KEY (deployment_id),
  CONSTRAINT session_meta_chk_1 CHECK (epoch > 0),
  CONSTRAINT session_meta_chk_2 CHECK (policy_revision > 0),
  CONSTRAINT session_meta_chk_3 CHECK (quarantined IN (0,1)),
  CONSTRAINT session_meta_chk_4 CHECK (deployment_id <> UNHEX(REPEAT('00',32)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE session_installations (
  installation_id BINARY(16) NOT NULL,
  deployment_id BINARY(32) NOT NULL,
  routing_id CHAR(9) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  generation BIGINT UNSIGNED NOT NULL,
  leaf_sha256 BINARY(32) NOT NULL,
  state TINYINT UNSIGNED NOT NULL DEFAULT '0',
  history_verified TINYINT UNSIGNED NOT NULL DEFAULT '0',
  exclusivity_verified TINYINT UNSIGNED NOT NULL DEFAULT '0',
  PRIMARY KEY (installation_id),
  UNIQUE KEY deployment_routing (deployment_id,routing_id),
  UNIQUE KEY deployment_leaf (deployment_id,leaf_sha256),
  CONSTRAINT session_installation_meta FOREIGN KEY (deployment_id)
    REFERENCES session_meta (deployment_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT session_installations_chk_1 CHECK (generation > 0),
  CONSTRAINT session_installations_chk_2 CHECK (state IN (0,1,2,3)),
  CONSTRAINT session_installations_chk_3 CHECK (history_verified IN (0,1)),
  CONSTRAINT session_installations_chk_4 CHECK (exclusivity_verified IN (0,1)),
  CONSTRAINT session_installations_chk_5 CHECK (installation_id <> UNHEX(REPEAT('00',16))),
  CONSTRAINT session_installations_chk_6 CHECK (leaf_sha256 <> UNHEX(REPEAT('00',32))),
  CONSTRAINT session_installations_chk_7 CHECK (state <> 1 OR (history_verified = 1 AND exclusivity_verified = 1))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE session_enrollment_keys (
  installation_id BINARY(16) NOT NULL,
  deployment_id BINARY(32) NOT NULL,
  tls_public_key BINARY(32) NOT NULL,
  slot TINYINT UNSIGNED NOT NULL,
  PRIMARY KEY (installation_id),
  UNIQUE KEY deployment_key (deployment_id,tls_public_key),
  UNIQUE KEY deployment_slot (deployment_id,slot),
  CONSTRAINT session_enrollment_installation FOREIGN KEY (installation_id)
    REFERENCES session_installations (installation_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT session_enrollment_meta FOREIGN KEY (deployment_id)
    REFERENCES session_meta (deployment_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT session_enrollment_keys_chk_1 CHECK (slot BETWEEN 1 AND 32),
  CONSTRAINT session_enrollment_keys_chk_2 CHECK (tls_public_key <> UNHEX(REPEAT('00',32)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE session_requests (
  deployment_id BINARY(32) NOT NULL,
  request_id BINARY(32) NOT NULL,
  epoch BIGINT UNSIGNED NOT NULL,
  viewer_id CHAR(9) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  host_id CHAR(9) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  viewer_leaf BINARY(32) NOT NULL,
  host_leaf BINARY(32) NOT NULL,
  PRIMARY KEY (deployment_id,request_id),
  CONSTRAINT session_request_meta FOREIGN KEY (deployment_id)
    REFERENCES session_meta (deployment_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT session_requests_chk_1 CHECK (epoch > 0),
  CONSTRAINT session_requests_chk_2 CHECK (request_id <> UNHEX(REPEAT('00',32))),
  CONSTRAINT session_requests_chk_3 CHECK (viewer_id <> host_id AND viewer_leaf <> host_leaf),
  CONSTRAINT session_requests_chk_4 CHECK (viewer_leaf <> UNHEX(REPEAT('00',32)) AND host_leaf <> UNHEX(REPEAT('00',32)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE session_policy_audit (
  deployment_id BINARY(32) NOT NULL,
  operation_id BINARY(16) NOT NULL,
  epoch BIGINT UNSIGNED NOT NULL,
  old_revision BIGINT UNSIGNED NOT NULL,
  new_revision BIGINT UNSIGNED NOT NULL,
  operation_kind TINYINT UNSIGNED NOT NULL,
  manifest_sha256 BINARY(32) NOT NULL,
  PRIMARY KEY (deployment_id,operation_id),
  UNIQUE KEY one_revision (deployment_id,new_revision),
  CONSTRAINT session_audit_meta FOREIGN KEY (deployment_id)
    REFERENCES session_meta (deployment_id) ON DELETE RESTRICT ON UPDATE RESTRICT,
  CONSTRAINT session_policy_audit_chk_1 CHECK (epoch > 0),
  CONSTRAINT session_policy_audit_chk_2 CHECK (old_revision > 0),
  CONSTRAINT session_policy_audit_chk_3 CHECK (operation_kind IN (1,2)),
  CONSTRAINT session_policy_audit_chk_4 CHECK (new_revision > old_revision)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
