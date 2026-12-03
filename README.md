# EloneAl Remote

**EloneAl Remote** is a free, independent, self-hosted remote access system. Its own Relay and Authority services let devices connect through infrastructure controlled by the deployment owner, without an account in a third-party cloud.

**Status as of December 3, 2026:** a working **Windows ↔ Windows MVP**, source version `0.1.0-alpha.9`. The project owner has tested real protected sessions between Windows computers. This is an **alpha**, not a stable public release or a claim of completed independent security auditing.

## Windows: implemented features

| Edition | Purpose |
| --- | --- |
| **Full Operator** | Connect to other devices, remote control, address book, favorites, history, file exchange, and clipboard |
| **Host Standard** | Receiving computer with the familiar full UI, but without outbound remote control |
| **Host-only (standalone)** | Compact receiving client with a permanent device ID |
| **Temporary Host** | A single EXE with the selected server address embedded and its own identity; the ID remains valid for **24 hours from first registration**, no permanent password; every incoming session requires consent |
| **Windows Service** | Installed Host mode with support for Windows sign-in/Winlogon and the secure desktop in tested configurations |

Changed screen regions, mouse/keyboard input, text clipboard, file sending, and the file manager are working. PIN entry on the Windows sign-in screen has been tested with the installed service. Some administrative actions require corresponding Windows privileges. Portable and temporary Hosts do not have the same capabilities as the installed service.

## Architecture

- **Windows:** Rust, Tauri 2, Vue 3, TypeScript; native agent and GUI.
- **Server:** Go, separate **Relay** (routing) and **Authority** (identity/admission), MySQL 8.4.
- **Security model:** TLS for infrastructure connections and a separate protected session between endpoints according to the project architecture; role/identity validation and connection authorization. This describes the implementation, not independent verification of every cryptographic property.
- **Deployment:** each administrator controls their own HTTPS domain, certificates, and trust configuration.

## Getting started

- [Build Windows clients and editions](docs/build/windows.md)
- [Generate a temporary Host EXE](docs/build/host-package.md)
- [Windows user guide](docs/user-guide/windows.md)
- [Install your own server on Ubuntu](docs/installation/server-ubuntu.md)
- [Architecture](docs/architecture/overview.md) · [Security model and trust boundaries](docs/architecture/security-overview.md)
- [Product roadmap](docs/product-roadmap.md)
- [Source publication policy](PUBLICATION.md) · [Security policy](SECURITY.md)
- [0BSD license](LICENSE) · [Licensing explanation](docs/licensing.md)
- [First public release](https://github.com/OneATV/EloneAl_Remote_Public/releases/tag/v0.1.0-alpha.9-public.1) · [English release notes](docs/releases/v0.1.0-alpha.9-public.1.md)

The documentation uses `https://remote.example.com:43871` as an example address; this is **not a live server**. Operation requires your own correctly configured server and access policy. Do not copy somebody else's private keys, Windows DPAPI identity, or Authority configuration.

## Repository layout

- `apps/desktop` — GUI and Windows integration; `apps/agent` — native agent.
- `crates` — shared Rust libraries; `server` — Go server services and MySQL migrations.
- `protocol` — shared definitions; `scripts` — Windows distribution build scripts.
- `docs` — user and engineering documentation.

Sources are published as a **separate snapshot**, without the private development repository's history. Published source does not imply the availability of signed builds. Changes in the source tree and version `alpha.9` do not necessarily correspond byte-for-byte to existing EXEs; releases require a pinned commit and checksums.

## Limitations

Windows client stability and usability, reproducible deployment on third-party servers, code signing, and distribution are ongoing work. **macOS is under development but has not been released**; Android and Linux are not announced as supported clients. Commercial use and any deployment must follow the organization's own security requirements. The developer does not claim completed certification or an independent security audit.

The **[0BSD license](LICENSE)** permits personal and commercial use, modification, and redistribution of the project's own code. Third-party components have their own licenses.
