# Engineering rules for EloneAl Remote

The owner directs development and performs builds, runtime tests and deployment. Do not start laboratory execution, external reviews, repeated acceptance cycles, service restarts or code changes without an explicit task.

## Current product baseline

- Windows-to-Windows remote desktop, control, files, clipboard and permanent-password access work through a self-hosted Relay + Authority.
- main is the normal working branch. Avoid extra branches unless needed.
- Preserve functioning behavior. Never treat older diagnostic pilot documentation as a statement that today's product has no remote access.

## Security and implementation

- Do not bypass authentication, role/policy checks, host-side consent requirements or OS privilege boundaries.
- Remote-control identity and permanent passwords must not be logged or exposed in documentation.
- Elevated Windows functionality must be explicitly authorized; a SYSTEM service is not a blanket remote administrator grant.
- Prefer existing verified cryptographic libraries; no unauthenticated fallback, no silent root-store modification.
- Implement minimal scoped changes only after an owner request. Suggest focused checks when justified, but the owner decides which builds or tests to run.
- Update user-facing docs only when behavior actually changes. Mark planned capabilities as planned.

## Documentation

- Use generic example addresses (remote.example.com and documentation-only IP ranges). Do not include organization-specific domains, internal network topology, credentials or server identities.
- Historical ADRs/security records remain evidence, not instructions for normal product work.
- For Windows builds see docs/build/windows.md; for server setup see docs/installation/server-ubuntu.md.
