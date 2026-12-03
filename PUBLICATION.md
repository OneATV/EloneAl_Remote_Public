# Public source snapshot policy

The working development repository is private. This repository receives **selected sanitized snapshots**, not a fork, mirror, or copy of private Git history.

**Snapshot prepared 2026-12-03** from private development `main` at commit `82c01115cdfdc4b4b7afc60a6e6f2ea8ecab59dc`, for the Windows MVP `0.1.0-alpha.9`. The public-copy commit is independent of that commit, and this policy does **not** certify reproducible binaries.

## Included

- Windows Desktop (Full Operator, Host Standard, Host-only) and Windows agent source.
- Host package generator scripts, relevant Rust libraries, protocol definitions and Go server components.
- Current MySQL migration, including 24-hour temporary Host ID support.
- Generic Windows build, self-hosting, user and security documentation.
- Local test addresses are substituted for organization-specific IPs where needed.

## Excluded

- Private development repository history.
- Organization-specific server addresses, actual credentials, private keys, cert material, backups or logs.
- Formal/lab archives, internal review records, experimental scaffolding not needed for the Windows snapshot.
- Legacy deployment templates that are not valid for the current product server.

## Release boundary

This repository is a **source snapshot**, not a signed Windows binary release, certified security audit, auto-updater or turnkey public production deployment.

Before changing repository visibility to Public: inspect the full tree for sensitive material, confirm ownership and third-party licenses, and have the owner build from **these published sources** on their own system. Build and runtime verification have not been performed as part of this snapshot refresh.

The original project code is provided under [0BSD](LICENSE), subject to the rights of its owners; third-party components keep their own licenses.
