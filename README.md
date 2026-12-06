# EloneAl Remote

**EloneAl Remote** is a free, independent, self-hosted remote access system with its own Relay and Authority services. It does not require an account with a third-party remote desktop cloud.

**Current public source version: `0.2.0-alpha.1` — alpha source snapshot (December 6, 2026).** This is an active development preview, **not** a signed or independently certified release.

## Current platforms

| Platform | Edition | Current functionality |
| --- | --- | --- |
| Windows 10/11 | **Full Operator** | Connect to other devices, remote screen, mouse/keyboard (for Windows hosts), Android touch and system navigation, favorites/history, file manager |
| Windows | **Host Standard** | Full receiving UI without outbound operator controls |
| Windows | **Host-only** | Compact receiving application with permanent ID |
| Windows | **Temporary Host** | Single EXE with server settings embedded, 24-hour temporary ID and mandatory manual consent |
| Windows | **Installed Host service** | Secure desktop / sign-in support in tested configurations |
| Android 10+ | **Host-only** | Receive operator sessions with screen sharing, touch/scroll, Back/Home/Recents, and bidirectional file manager |
| Ubuntu/Linux | **Relay + Authority servers** | Self-hosted HTTPS/WSS routing, enrollment and authorization with MySQL 8.4 |

**Android is receiving-only.** Windows Operator can connect to it; this does not add an Android operator client. Android input is limited to approved touch/gestures/system navigation. Arbitrary keyboard injection and clipboard synchronization are not enabled for Android.

For Android, the device owner must explicitly start screen capture and **approve each incoming session**. The control and file-manager checkboxes can be preselected when their Android system permissions exist, but no session is accepted automatically. Android screen projection ends when the application is closed; an approved session may remain active when the user simply presses Home.

## Build and installation

- [Windows editions](docs/build/windows.md) · [Temporary Host generator](docs/build/host-package.md)
- [Android Host-only — Android Studio and Gradle](docs/build/android.md)
- [Install your own Ubuntu server](docs/installation/server-ubuntu.md)
- [Windows user guide](docs/user-guide/windows.md)
- [Architecture](docs/architecture/overview.md) · [Security overview](docs/architecture/security-overview.md)
- [Release notes for 0.2.0-alpha.1](docs/releases/v0.2.0-alpha.1.md)
- [Source publication policy](PUBLICATION.md) · [Security policy](SECURITY.md)

Desktop app icons are generated automatically from `apps/desktop/src-tauri/icons/eloneal-remote.svg` when running the normal `npm run build` script. Android includes an adaptive launcher icon.

## Security and practical limitations

The infrastructure connection and endpoint-specific protected channels use TLS, authenticated identities and per-session authorization. This describes the implementation and does not constitute a formal security certification. A deployment needs its own hostname, publicly trusted TLS certificate, dedicated Authority and database setup.

Use `https://remote.example.com:43871` only as an **example**, not as a functioning server. Never copy production database contents, private CA keys, deployment IDs, passwords or device identities from any existing installation.

The owner has manually exercised Windows remote support and Windows Operator ↔ Android Host-only screen/touch/navigation and file transfers. Continuous stability, latency, installer quality, macOS distribution and independent reproducible release builds remain ongoing work. **macOS source is not part of this public snapshot.**

This repository is an independent, curated source snapshot, **not a mirror** of the private development history.

**License:** [0BSD](LICENSE) for project-owned code; third-party components retain their licenses.
