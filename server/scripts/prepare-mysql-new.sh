#!/usr/bin/env bash
# EloneAl Remote: MySQL for a BRAND NEW, empty installation only.
# No DROP, no overwrite and no source installation credentials.
set -euo pipefail
umask 077

if (( EUID != 0 )); then echo "Run as root, e.g. sudo bash $0" >&2; exit 1; fi
for bin in mysql openssl; do
  command -v "$bin" >/dev/null || { echo "Missing $bin" >&2; exit 1; }
done
server_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
authority_schema="$server_dir/migrations/mysql/authority/0001_authority_schema.up.sql"
[[ -r "$authority_schema" ]] || { echo "Missing Authority migration" >&2; exit 1; }
secret_dir=/etc/eloneal-remote
for f in relay.env authority.env setup.env; do
  if [[ -e "$secret_dir/$f" ]]; then
    echo "$secret_dir/$f already exists; refusing to overwrite" >&2
    exit 1
  fi
done
found="$(mysql --batch --skip-column-names -e \
  "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME IN ('eloneal_remote','eloneal_authority');")"
if [[ "$found" != "0" ]]; then
  echo "An EloneAl database already exists. This script is NEW-INSTALL ONLY." >&2
  exit 1
fi
version="$(mysql --batch --skip-column-names -e "SELECT VERSION();")"
if [[ "$version" != 8.4.* ]]; then
  echo "MySQL 8.4 LTS required, found $version" >&2
  exit 1
fi

# Generate SQL-safe hex secrets; never write credentials into git or command lines.
relay_secret="$(openssl rand -hex 24)"
reader_secret="$(openssl rand -hex 24)"
issuer_secret="$(openssl rand -hex 24)"
policy_secret="$(openssl rand -hex 24)"
setup_secret="$(openssl rand -hex 24)"

# MySQL DDL is not transactional. On any failure stop, reconcile manually;
# never automatically retry after a partially applied migration.
mysql <<SQL
CREATE DATABASE eloneal_remote CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
CREATE DATABASE eloneal_authority CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
CREATE USER 'er_relay'@'127.0.0.1' IDENTIFIED BY '${relay_secret}';
CREATE USER 'er_authority_reader'@'127.0.0.1' IDENTIFIED BY '${reader_secret}';
CREATE USER 'er_authority_issuer'@'127.0.0.1' IDENTIFIED BY '${issuer_secret}';
CREATE USER 'er_authority_policy'@'127.0.0.1' IDENTIFIED BY '${policy_secret}';
CREATE USER 'er_authority_setup'@'127.0.0.1' IDENTIFIED BY '${setup_secret}';
SQL

for migration in \
  0001_foundation.up.sql \
  0002_quick_devices.up.sql \
  0003_quick_device_tls.up.sql \
  0004_quick_device_expiry.up.sql
do
  mysql eloneal_remote < "$server_dir/migrations/mysql/$migration"
done
mysql eloneal_authority < "$authority_schema"

# Runtime Relay only manages device IDs, not Authority policy.
# Authority reader sees current issued certs; issuer can lock device rows.
# The separate policy account can read eligibility and claim session requests.
# Only the OFFLINE setup account can create/quarantine deployment metadata.
mysql <<SQL
GRANT SELECT, INSERT ON eloneal_remote.quick_devices TO 'er_relay'@'127.0.0.1';
GRANT SELECT ON eloneal_remote.quick_devices TO 'er_authority_reader'@'127.0.0.1';
GRANT SELECT ON eloneal_remote.quick_device_tls TO 'er_authority_reader'@'127.0.0.1';
GRANT SELECT, UPDATE ON eloneal_remote.quick_devices TO 'er_authority_issuer'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE ON eloneal_remote.quick_device_tls TO 'er_authority_issuer'@'127.0.0.1';

GRANT SELECT ON eloneal_authority.session_meta TO 'er_authority_policy'@'127.0.0.1';
GRANT SELECT ON eloneal_authority.session_installations TO 'er_authority_policy'@'127.0.0.1';
GRANT INSERT ON eloneal_authority.session_requests TO 'er_authority_policy'@'127.0.0.1';

GRANT SELECT, INSERT, UPDATE ON eloneal_authority.session_meta TO 'er_authority_setup'@'127.0.0.1';
GRANT SELECT ON eloneal_authority.session_installations TO 'er_authority_setup'@'127.0.0.1';
GRANT SELECT ON eloneal_authority.session_enrollment_keys TO 'er_authority_setup'@'127.0.0.1';
GRANT SELECT ON eloneal_authority.session_requests TO 'er_authority_setup'@'127.0.0.1';
GRANT SELECT, INSERT ON eloneal_authority.session_policy_audit TO 'er_authority_setup'@'127.0.0.1';
SQL

install -d -o root -g root -m 0700 "$secret_dir"
cat > "$secret_dir/relay.env" <<EOF
ELONEAL_MYSQL_DSN="er_relay:${relay_secret}@tcp(127.0.0.1:3306)/eloneal_remote"
EOF
cat > "$secret_dir/authority.env" <<EOF
ELONEAL_MYSQL_DSN="er_authority_reader:${reader_secret}@tcp(127.0.0.1:3306)/eloneal_remote"
ELONEAL_TLS_PROVISIONING_DSN="er_authority_issuer:${issuer_secret}@tcp(127.0.0.1:3306)/eloneal_remote"
ELONEAL_PRODUCT_AUTHORITY_DSN="er_authority_policy:${policy_secret}@tcp(127.0.0.1:3306)/eloneal_authority"
ELONEAL_PRODUCT_AUTHORITY_EPOCH=1
EOF
cat > "$secret_dir/setup.env" <<EOF
ELONEAL_SELFHOST_ADMIN_DSN="er_authority_setup:${setup_secret}@tcp(127.0.0.1:3306)/eloneal_authority"
EOF
chmod 0600 "$secret_dir/relay.env" "$secret_dir/authority.env" "$secret_dir/setup.env"
chown root:root "$secret_dir/relay.env" "$secret_dir/authority.env" "$secret_dir/setup.env"

echo "NEW MySQL schemas and SQL roles prepared. Secrets stored in $secret_dir (root-only)."
echo "No Authority policy initialized, no services started. Complete trust and attended bootstrap separately."
