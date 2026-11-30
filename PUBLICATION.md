# Public source snapshot policy

EloneAl Remote is developed in a separate private repository. This repository receives a **new copy of selected files**, never a fork, mirror, or a shared commit history.

## Included

- Windows desktop and agent sources, including the Tauri icons and lockfiles.
- Shared Rust libraries, Go server sources, current SQL migration scripts and protocol .proto definitions.
- Generic build, deployment and Windows user instructions.
- A development-only MySQL Compose example.

## Deliberately excluded

- Historical security reviews, laboratories, development notes and prototype scripts unrelated to the Windows MVP.
- Organization-specific deployment configurations, real server addresses, keys, certificates, credentials and backups.
- Source-control history from the private development repository.
- Legacy systemd unit templates that target outdated pilot executable modes.

## Release boundary

The presence of files here is **not** a statement that a clean-room server installation, code signing or automated updates have been validated. The server installation guide marks the configuration steps that still require administrator-specific setup.

The project owner selected a custom [EloneAl Remote Free Product License](LICENSE): free use, modification and no-fee redistribution, with paid IT services allowed but sale of the Software prohibited. This makes the source **source-available, not OSI open-source**. License and third-party dependency compatibility require legal/ownership checks before publishing the repository.

Before switching repository visibility to Public, review the complete tree for sensitive data and have the project owner perform a build using the published source. This is a preparation step, not a completed release.
