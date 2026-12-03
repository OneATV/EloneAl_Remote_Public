# Self-hosting EloneAl Remote

EloneAl Remote is an independent, self-hosted remote access system. The working Windows MVP uses dedicated Go **Relay** and **Authority** services and two **MySQL 8.4** databases.

## Installing on a new Ubuntu server

**Current instructions:** [Install your own server](../installation/server-ubuntu.md).

Two primary SQL files were added to `main` after the first public release:

- [`01-new-databases.sql`](../../server/setup/01-new-databases.sql) creates both databases and sources their SQL table migrations: 7 tables for the primary database and 5 for Authority, based on the working server's schema as of December 3, 2026.
- [`02-new-accounts.sql`](../../server/setup/02-new-accounts.sql) creates five separate SQL users with MySQL-generated passwords and grants their respective privileges.

After generating new Authority keys for a fresh installation, add **one initial `session_meta` row** using a normal SQL `INSERT` and the new `deployment_id` from `trusted-deployment.json`. The command appears in the installation guide. No additional Go or Bash bootstrap executable is necessary. Both services use ordinary `systemd` units.

**Requirements:** empty databases on a new server, your own DNS, TLS certificates, a private IP for Authority, and an external firewall/NAT. **Nginx is not required:** both Go services terminate TLS 1.3 themselves. An unintegrated TLS-terminating reverse proxy is not interchangeable with their trust model.

## Security and compatibility

- Product Relay requires a real external network perimeter; `ELONEAL_ROUTER_PERIMETER_PILOT=1` does not create firewall rules.
- `authority.<Relay hostname>` uses its own DNS name and certificate for discovery on TCP 43872.
- The current attended policy does not prove that device cloning is impossible. Sessions still require current certificates, admission checks, and consent from the remote endpoint.
- **Do not execute** fresh-install SQL, `Authority -mode init`, or the initial policy `INSERT` on an existing live server.
- These files in `main` **are not included in tag `v0.1.0-alpha.9-public.1`**. The first complete clean-Ubuntu deployment and build/verification must be performed by the deployment owner.
- ACME certificate renewal and synchronization of local certificate copies, Authority recovery procedures, and adaptation to VPS environments without private IPs still require administrative work.

[Windows user guide](../user-guide/windows.md) · [Windows build guide](../build/windows.md) · [First public release](https://github.com/OneATV/EloneAl_Remote_Public/releases/tag/v0.1.0-alpha.9-public.1).
