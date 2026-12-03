-- EloneAl Remote — NEW INSTALL ONLY, MySQL 8.4.
-- Run only after 01-new-databases.sql, as a MySQL administrative account.
-- Creates FIVE distinct local SQL users. MySQL will OUTPUT randomly generated
-- cleartext passwords: store them securely immediately and never share logs.
-- No passwords or deployment-specific identifiers are stored in Git.
-- Host 127.0.0.1 matches Go DSNs using tcp(127.0.0.1:3306).

CREATE USER 'er_relay'@'127.0.0.1' IDENTIFIED BY RANDOM PASSWORD;
CREATE USER 'er_authority_reader'@'127.0.0.1' IDENTIFIED BY RANDOM PASSWORD;
CREATE USER 'er_authority_issuer'@'127.0.0.1' IDENTIFIED BY RANDOM PASSWORD;
CREATE USER 'er_authority_policy'@'127.0.0.1' IDENTIFIED BY RANDOM PASSWORD;
CREATE USER 'er_authority_setup'@'127.0.0.1' IDENTIFIED BY RANDOM PASSWORD;

-- Product Relay: create and locate device IDs. No Authority privileges.
GRANT SELECT, INSERT ON eloneal_remote.quick_devices TO 'er_relay'@'127.0.0.1';

-- Authority: read current routing/peer certificate bindings.
GRANT SELECT ON eloneal_remote.quick_devices TO 'er_authority_reader'@'127.0.0.1';
GRANT SELECT ON eloneal_remote.quick_device_tls TO 'er_authority_reader'@'127.0.0.1';

-- Authority certificate issuer: row locking + issuance/renewal, but no
-- ability to create or authorize routing device records.
GRANT SELECT, UPDATE ON eloneal_remote.quick_devices TO 'er_authority_issuer'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE ON eloneal_remote.quick_device_tls TO 'er_authority_issuer'@'127.0.0.1';

-- Authority session permission: read policy, claim each unique request.
GRANT SELECT ON eloneal_authority.session_meta TO 'er_authority_policy'@'127.0.0.1';
GRANT SELECT ON eloneal_authority.session_installations TO 'er_authority_policy'@'127.0.0.1';
GRANT INSERT ON eloneal_authority.session_requests TO 'er_authority_policy'@'127.0.0.1';

-- OFFLINE administrator for the first policy row and later quarantine.
-- Keep these credentials OUT OF runtime service environment.
GRANT SELECT, INSERT, UPDATE ON eloneal_authority.session_meta TO 'er_authority_setup'@'127.0.0.1';
GRANT SELECT ON eloneal_authority.session_installations TO 'er_authority_setup'@'127.0.0.1';
GRANT SELECT ON eloneal_authority.session_enrollment_keys TO 'er_authority_setup'@'127.0.0.1';
GRANT SELECT ON eloneal_authority.session_requests TO 'er_authority_setup'@'127.0.0.1';
GRANT SELECT, INSERT ON eloneal_authority.session_policy_audit TO 'er_authority_setup'@'127.0.0.1';

-- No FLUSH PRIVILEGES necessary for CREATE USER / GRANT.
