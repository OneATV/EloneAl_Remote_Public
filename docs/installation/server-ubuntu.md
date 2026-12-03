# EloneAl Remote — Installing on a Fresh Ubuntu Server

**Documentation version: December 3, 2026; branch `main`.** The server SQL setup files were added **after** the first public release, `v0.1.0-alpha.9-public.1`, and are not present in that tag.

**Approach: no extra installer programs.** Both database schemas are created with ordinary SQL commands, using the structure of a working EloneAl Remote server as a reference. Everything below is for a **NEW installation only**. Never run `CREATE DATABASE`, `CREATE USER`, `-mode init`, or initial policy setup on an existing active deployment. Preparing this guide did not modify any running server.

## 1. Requirements

- Ubuntu Server x86_64 with `systemd`, correctly synchronized NTP/chrony, Git, an appropriate Go version from `server/go.mod`, and **MySQL 8.4 LTS** (not MariaDB).
- A domain name pointing to the new server; this guide uses `remote.example.com`.
- Another DNS name, `authority.remote.example.com`, for independent Authority discovery.
- A **private IPv4 address** on the server, illustrated as `10.42.0.10`. Relay binds to a specific IP (not `0.0.0.0`). Authority requires a private IPv4 and rejects loopback and public IP addresses.
- An external firewall/NAT properly configured for the required TLS endpoints: TCP 43871 (Relay) and TCP 43872 (Authority), subject to your access policy. **Do not expose MySQL port 3306 or local diagnostics port 8080 to the internet.**
- Two distinct publicly trusted TLS certificates: one for `remote.example.com`, the other with **exactly one DNS SAN, `authority.remote.example.com`**, for independent discovery.

**Nginx is not required:** Relay and Authority provide their own TLS 1.3 listeners. Introducing a TLS-terminating reverse proxy is not interchangeable with direct TLS/mTLS connections.

**A hostname detail:** during initialization, the `-authority` argument uses **the same DNS hostname as Relay**, but with Authority's port: `https://remote.example.com:43872`. The separate `authority.remote.example.com` hostname is used **for discovery through SNI**. These names are not interchangeable.

## 2. Obtain the source and build two Go binaries

Install **MySQL 8.4 specifically**, a suitable Go toolchain, and standard utilities from trusted package sources for your Ubuntu version:

~~~bash
sudo apt-get update
sudo apt-get install -y ca-certificates git curl openssl chrony build-essential certbot
mysql --version
go version
chronyc tracking
~~~

Example for a new installation from current `main`:

~~~bash
mkdir -p ~/source/repos
cd ~/source/repos
git clone https://github.com/OneATV/EloneAl_Remote_Public.git
cd EloneAl_Remote_Public/server

go build -trimpath \
  -ldflags "-X elonealremote/server/internal/httpapi.Version=$(cat ../VERSION)" \
  -o /tmp/er-product-relay ./cmd/er-server
go build -trimpath -o /tmp/er-product-authority ./cmd/er-authority-bootstrap
~~~

**No `er-selfhost-policy` tool or Bash database installer is needed.** The server owner performs the build and verifies it; these commands were not executed automatically when this guide was prepared.

## 3. Create both databases with SQL

The public repository includes **two main SQL setup files for a new server**:

1. [`server/setup/01-new-databases.sql`](../../server/setup/01-new-databases.sql) creates `eloneal_remote` and `eloneal_authority`, then loads the existing table migrations. This produces **7 tables** in the primary database and **5 tables** in Authority. The Authority structure is based on a working database as of December 3, 2026.
2. [`server/setup/02-new-accounts.sql`](../../server/setup/02-new-accounts.sql) creates five separate SQL accounts and grants privileges for their respective purposes.

Run the following **from the repository root**, not the `server` subdirectory: the SQL `source` statements refer to relative paths.

~~~bash
cd ~/source/repos/EloneAl_Remote_Public
sudo mysql < server/setup/01-new-databases.sql
~~~

This is a **non-idempotent, one-time initialization**. Existing database names should cause it to fail. **Do not run it twice:** MySQL DDL is not a single atomic transaction. If a command fails partway through, stop and investigate rather than rerunning the file on the partially created schema.

To inspect the table counts without changing anything:

~~~bash
sudo mysql -N -e "SELECT TABLE_SCHEMA,COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA IN ('eloneal_remote','eloneal_authority') GROUP BY TABLE_SCHEMA;"
~~~

Expected: `eloneal_remote` — `7`; `eloneal_authority` — `5`.

## 4. Create SQL users and save their passwords

~~~bash
cd ~/source/repos/EloneAl_Remote_Public
sudo mysql < server/setup/02-new-accounts.sql
~~~

MySQL 8.4 supports `CREATE USER ... IDENTIFIED BY RANDOM PASSWORD`. MySQL **displays each generated password once**. Store all five passwords securely in a secrets manager or protected root-only configuration files. Do not send them in chat, attach command output containing passwords to an issue, commit them to Git, or leave them in publicly accessible terminal logs.

| SQL user | Database and purpose |
| --- | --- |
| `er_relay` | Register and find device IDs in `eloneal_remote` |
| `er_authority_reader` | Read current registrations and certificates |
| `er_authority_issuer` | Issue and renew TLS certificates |
| `er_authority_policy` | Check policy and record unique session requests |
| `er_authority_setup` | Initial policy setup or suspension only; **never give this account to runtime services** |

These SQL users are configured for `127.0.0.1`, matching the Go DSN examples below. For a remote database, adapt the accounts, transport TLS, and grants separately. These SQL files do not create Linux users.

## 5. Linux users and server binaries

On a **fresh** Ubuntu installation:

~~~bash
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin eloneal-remote
sudo useradd --system --user-group --home /var/lib/eloneal-authority --shell /usr/sbin/nologin eloneal-authority
sudo install -d -o eloneal-authority -g eloneal-authority -m 0700 /var/lib/eloneal-authority

sudo install -o root -g root -m 0755 /tmp/er-product-relay /usr/local/bin/er-product-relay
sudo install -o root -g root -m 0755 /tmp/er-product-authority /usr/local/bin/er-product-authority

sudo install -d -o root -g eloneal-remote -m 0750 /etc/eloneal-remote
sudo install -d -o root -g eloneal-remote -m 0750 /etc/eloneal-remote/tls
~~~

## 6. Certificates

Replace `remote.example.com` with your own DNS names **before** running the commands. If inbound TCP 80 is available and unused for ACME HTTP-01:

~~~bash
sudo certbot certonly --standalone -d remote.example.com
sudo certbot certonly --standalone -d authority.remote.example.com
~~~

Use **separate certificates and private keys**. If TCP 80 cannot be exposed, choose a DNS-01 method supported by your DNS provider. The discovery certificate must have **only one DNS SAN**, exactly `authority.remote.example.com`, without a wildcard or extra names.

Create copies accessible to the Relay service only:

~~~bash
sudo install -o root -g eloneal-remote -m 0640 \
  /etc/letsencrypt/live/remote.example.com/fullchain.pem \
  /etc/eloneal-remote/tls/fullchain.pem
sudo install -o root -g eloneal-remote -m 0640 \
  /etc/letsencrypt/live/remote.example.com/privkey.pem \
  /etc/eloneal-remote/tls/privkey.pem
~~~

These are **copies**. They must be securely refreshed after certificate renewal; automatic synchronization is not implemented yet.

## 7. Initialize Authority once

On a brand-new installation, after replacing the example domain:

~~~bash
sudo -u eloneal-authority /usr/local/bin/er-product-authority \
  -mode init \
  -dir /var/lib/eloneal-authority/credentials \
  -relay https://remote.example.com:43871 \
  -authority https://remote.example.com:43872
~~~

**Do not create the `credentials` directory in advance:** `-mode init` creates it. The directory receives Authority keys and `trusted-deployment.json` with a new **random `deployment_id`**. The descriptor contains public fields; private `*.pk8` files must **never** be copied to clients or GitHub.

For independent discovery, install a separate certificate/key pair:

~~~bash
sudo install -o eloneal-authority -g eloneal-authority -m 0600 \
  /etc/letsencrypt/live/authority.remote.example.com/fullchain.pem \
  /var/lib/eloneal-authority/credentials/discovery-cert.pem
sudo install -o eloneal-authority -g eloneal-authority -m 0600 \
  /etc/letsencrypt/live/authority.remote.example.com/privkey.pem \
  /var/lib/eloneal-authority/credentials/discovery-key.pem
~~~

Relay reads **only the public JSON** from an authorized location:

~~~bash
sudo install -o root -g eloneal-remote -m 0640 \
  /var/lib/eloneal-authority/credentials/trusted-deployment.json \
  /etc/eloneal-remote/trusted-deployment.json
~~~

## 8. Initialize Authority metadata using ordinary SQL

A new server needs **one initial row** in `session_meta`. This is a regular SQL `INSERT`, not another installer.

Read the `deployment_id` from the **newly created** file:

~~~bash
sudo cat /var/lib/eloneal-authority/credentials/trusted-deployment.json
sudo mysql eloneal_authority
~~~

In the MySQL console, replace `PASTE_NEW_DEPLOYMENT_ID_HERE` with the `deployment_id` field from the file (a Base64URL string, usually 43 characters, **without embedded quotation marks**):

~~~sql
SET @id_text = 'PASTE_NEW_DEPLOYMENT_ID_HERE';

SET @id = FROM_BASE64(CONCAT(
  REPLACE(REPLACE(@id_text, '-', '+'), '_', '/'),
  REPEAT('=', MOD(4 - MOD(CHAR_LENGTH(@id_text), 4), 4))
));

SELECT OCTET_LENGTH(@id) AS deployment_bytes;

INSERT INTO session_meta (deployment_id, epoch, policy_revision, quarantined)
SELECT @id, 1, 1, 0
WHERE OCTET_LENGTH(@id) = 32
  AND @id <> UNHEX(REPEAT('00', 32))
  AND NOT EXISTS (SELECT 1 FROM session_meta);

SELECT ROW_COUNT() AS initialized_rows;
~~~

**Expected result:** `deployment_bytes = 32` and `initialized_rows = 1`. If the result is `0` or an error occurs, **do not start Authority** until you understand the cause. Never run this operation on an existing deployment. `epoch=1` is only the initial epoch of a new installation; do not reset or recreate policy when restoring a backup.

The current standard `attended` policy still requires a valid device certificate and binding, independent session admission checks, and consent from the remote computer. It **does not** claim to prove cryptographically that device cloning is impossible.

## 9. Two environment files, no generators

Create `/etc/eloneal-remote/relay.env` and `/etc/eloneal-remote/authority.env` with permissions **root:root, 0600**. Replace the `SECRET_x` placeholders with the appropriate MySQL-generated passwords (never share them). `systemd` reads these files when starting the services.

`/etc/eloneal-remote/relay.env`:

~~~ini
ELONEAL_MYSQL_DSN="er_relay:SECRET_1@tcp(127.0.0.1:3306)/eloneal_remote"
ELONEAL_SERVER_IDENTITY=remote.example.com
ELONEAL_TLS_LISTEN_ADDR=10.42.0.10:43871
ELONEAL_TLS_CERT_FILE=/etc/eloneal-remote/tls/fullchain.pem
ELONEAL_TLS_KEY_FILE=/etc/eloneal-remote/tls/privkey.pem
ELONEAL_PRODUCT_RELAY=1
ELONEAL_ROUTER_PERIMETER_PILOT=1
ELONEAL_TRUST_CONFIG_FILE=/etc/eloneal-remote/trusted-deployment.json
~~~

`/etc/eloneal-remote/authority.env`:

~~~ini
ELONEAL_MYSQL_DSN="er_authority_reader:SECRET_2@tcp(127.0.0.1:3306)/eloneal_remote"
ELONEAL_TLS_PROVISIONING_DSN="er_authority_issuer:SECRET_3@tcp(127.0.0.1:3306)/eloneal_remote"
ELONEAL_PRODUCT_AUTHORITY_DSN="er_authority_policy:SECRET_4@tcp(127.0.0.1:3306)/eloneal_authority"
ELONEAL_PRODUCT_AUTHORITY_EPOCH=1
~~~

`SECRET_5` (the `er_authority_setup` account) **must not** be placed in either runtime environment file. It is required only for separate administrative actions and is stored independently. MySQL passwords may contain special characters: escape them correctly for a `systemd EnvironmentFile`; never use the placeholders literally.

Restrict access:

~~~bash
sudo chown root:root /etc/eloneal-remote/relay.env /etc/eloneal-remote/authority.env
sudo chmod 0600 /etc/eloneal-remote/relay.env /etc/eloneal-remote/authority.env
~~~

**Do not enable** `ELONEAL_ROUTER_PERIMETER_PILOT=1` on a Relay exposed indiscriminately to the internet without a real, configured external firewall. This flag does not create firewall rules.

## 10. systemd

`/etc/systemd/system/eloneal-remote.service`:

~~~ini
[Unit]
Description=EloneAl Remote Relay
Wants=network-online.target mysql.service
After=network-online.target mysql.service

[Service]
Type=simple
User=eloneal-remote
Group=eloneal-remote
EnvironmentFile=/etc/eloneal-remote/relay.env
ExecStart=/usr/local/bin/er-product-relay
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
UMask=0077

[Install]
WantedBy=multi-user.target
~~~

`/etc/systemd/system/eloneal-authority.service`:

~~~ini
[Unit]
Description=EloneAl Remote Authority
Wants=network-online.target mysql.service
After=network-online.target mysql.service

[Service]
Type=simple
User=eloneal-authority
Group=eloneal-authority
EnvironmentFile=/etc/eloneal-remote/authority.env
ExecStart=/usr/local/bin/er-product-authority -mode product -dir /var/lib/eloneal-authority/credentials -listen 10.42.0.10:43872
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
UMask=0077

[Install]
WantedBy=multi-user.target
~~~

**Replace the private IP address** in `ExecStart`. After configuring DNS, firewall, certificates, both databases, and the environment files, the owner of the **new** server may run:

~~~bash
sudo systemd-analyze verify /etc/systemd/system/eloneal-remote.service /etc/systemd/system/eloneal-authority.service
sudo systemctl daemon-reload
sudo systemctl enable --now eloneal-authority.service eloneal-remote.service
~~~

None of these commands were run automatically while preparing this repository.

## 11. Check service status

~~~bash
systemctl --no-pager status eloneal-remote.service eloneal-authority.service
sudo journalctl -u eloneal-remote.service -n 80 --no-pager
sudo journalctl -u eloneal-authority.service -n 80 --no-pager
sudo ss -lntp
curl --tlsv1.3 --fail-with-body https://remote.example.com:43871/v1/hello
curl --tlsv1.3 --fail-with-body https://authority.remote.example.com:43872/v1/deployment
~~~

`/v1/hello` is a diagnostic endpoint and **does not by itself prove** that remote control is fully ready. The second `curl` checks discovery, not a positively authorized mTLS session. After startup, a real connection between two Windows devices on the **new** server is still required.

## 12. Scope and upgrades

- Installation using these SQL files **has not yet been verified on a clean Ubuntu system by the project owner**. This is a first manual installation procedure, not a claim that setup is guaranteed to work in every environment.
- **New independent deployment:** use the SQL schemas from the repository, but generate your own `deployment_id`, CA keys, SQL passwords, and empty device registry. Another deployment's data and secrets must not be used as a template for an independent installation.
- **Migration or restoration of an existing deployment:** this is a different procedure. To preserve devices and trust, consistently back up/transfer both databases, the existing `deployment_id`, private CA keys, trust profiles, and required access configuration. Do not run fresh-install SQL files or `Authority -mode init` on the migrated system. Use protected backups, access controls, and a separate integrity/continuity assessment of Authority's current state.
- MySQL DDL is not an atomic installer; do not rerun SQL on partially initialized databases after an error.
- Do not repeat `Authority -mode init`, reset an old `epoch=1` after a rollback, or manually alter `session_meta` on a running system.
- TLS certificates copied from ACME directories must be refreshed when renewed. Authority recovery, availability, and possible key rotation remain separate operational work.
- The new SQL files are in `main` and **are not part of** the previously published `v0.1.0-alpha.9-public.1`. A later binary release requires a separate build and verification by its owner.

[Self-hosting](../operations/self-hosting.md) · [Windows guide](../user-guide/windows.md) · [First public release](https://github.com/OneATV/EloneAl_Remote_Public/releases/tag/v0.1.0-alpha.9-public.1).
