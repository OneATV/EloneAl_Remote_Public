# Security Policy — EloneAl Remote

**Date: December 3, 2026. Version: 0.1.0-alpha.9 (Windows MVP).**

Unlike the early prototype, the project now provides working Windows remote control. However, this is an **alpha**, not an independently audited or certified release. A successful test connection must not be interpreted as a guarantee that every deployment is secure.

## Architectural safeguards

The project implements separate device identities, Windows DPAPI protection for local key material, TLS, separate Relay and Authority roles, session authorization checks, and either manual consent or a permanent password in editions where that is permitted. Temporary Host requires consent for every connection and does not allow a permanent password.

Details: [security overview](docs/architecture/security-overview.md).

## Outstanding work before broad deployment

- Independent verification of the E2E TLS chain and whether Relay can access the contents of every data channel.
- Measurement of how quickly screen capture, input, clipboard, and file operations stop after consent is revoked, authorization expires, or connectivity fails.
- Testing permanent passwords, attempt limits, session isolation, file manager permissions, and Windows Service mode.
- Signed release EXEs, hashes tied to pinned commits, a secure update mechanism, and dependency checks.

These are **areas requiring verification, not claims that particular vulnerabilities exist**. Do not share private keys, user-session contents, or production database dumps for public publication.

## Reporting a vulnerability

Report potential vulnerabilities to the repository owner via a **non-public channel** (for example, GitHub private vulnerability reporting, if enabled). Do not post private keys, passwords, user data, exploitation details, or complete network logs in ordinary issues.

This snapshot provides **no guaranteed remediation SLA**. Verify the origin of binaries and your own configuration before use. Source and software are provided under [0BSD](LICENSE), without warranties.
