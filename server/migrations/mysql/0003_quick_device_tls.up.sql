-- Durable public device TLS binding; no private keys or session grants.
CREATE TABLE quick_device_tls (
  public_device_id CHAR(9) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  deployment_id BINARY(32) NOT NULL,
  tls_public_key BINARY(32) NOT NULL,
  leaf_der BLOB NOT NULL,
  PRIMARY KEY (public_device_id),
  UNIQUE KEY uq_quick_device_tls_key (tls_public_key),
  CONSTRAINT fk_quick_device_tls_device FOREIGN KEY (public_device_id)
    REFERENCES quick_devices (public_device_id),
  CONSTRAINT chk_quick_device_tls_leaf CHECK (OCTET_LENGTH(leaf_der) BETWEEN 1 AND 16384)
) ENGINE=InnoDB;

INSERT INTO schema_migrations (version, description)
VALUES ('0003_quick_device_tls', 'Durable automatic device TLS certificate binding');
