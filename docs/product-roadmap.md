# EloneAl Remote — Product Roadmap

**Updated: December 3, 2026.** Status is based on practical tests performed by the project owner, not independent certification. The active development branch is `main`; this repository is a separate publication snapshot.

## Implemented: Windows MVP `0.1.0-alpha.9`

- [x] Self-hosted Go Relay and Authority services, with MySQL 8.4.
- [x] Windows ↔ Windows connections through an owned server; permanent device identifiers.
- [x] Screen sharing, mouse, keyboard, clipboard, file transfer, and a file manager.
- [x] Permanent password where policy permits and manual consent for incoming connections.
- [x] Full Operator, Host Standard, Host-only, and a temporary Host EXE with a 24-hour ID.
- [x] Connection history, address book, and favorites.
- [x] Windows Service mode with Winlogon/PIN and secure-desktop access in the tested configuration.

## In progress and planned

1. **Windows:** reliability after minimizing/restoring windows, control after focus changes, reconnection, and UX improvements.
2. **Distribution:** signed EXEs, fixed identification of each build, verifiable checksums, installers, and updates.
3. **Server:** reproducible setup from scratch, permissions and trust configuration, export/restore of configuration and databases.
4. **Security:** documenting and testing revocation timing, E2E boundaries, service privileges, and file operations.
5. **macOS:** a separate client/Host based on the existing architecture; not yet released.
6. **Other OSes:** Linux, Android, and Android TV are not part of the finished Windows build.

Builds and tests are performed by the project owner; publishing this repository does not run them or constitute approval of new configurations.
