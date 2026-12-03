# EloneAl Remote Architecture — Windows MVP

**Status:** November 2026. This document describes the product topology actually in use, rather than the original single-process Go diagnostic server design.

~~~text
Windows (operator) ----- TLS / protected session -----+
                                                     |
                                          Self-hosted server
                                        +--------------------+
                                        | Relay (Go)         |
                                        | Authority (Go)     |
                                        | MySQL 8.4          |
                                        +--------------------+
                                                     |
Windows (remote host) -- TLS / protected session ----+
~~~

- **Relay** handles device connections, signaling, and data forwarding. It must not substitute for Authority's admission decision.
- **Authority** is a separate server component responsible for trust, authorization, restrictions, and admission checks.
- **MySQL 8.4** stores persistent data needed for registration and management. Private E2E session keys and screen contents must not be stored in SQL or logs.
- **Windows Desktop** combines operator and managed-host roles, using Rust, Tauri 2, and Vue 3.

Both computers initiate connections to the selected self-hosted server. Direct P2P connectivity and a third-party cloud account are not required for the working Windows MVP. Each administrator supplies their own domain, TLS setup, and SQL credentials.

### Verified functionality

Windows ↔ Windows remote desktop over the internet; mouse/keyboard input; file and clipboard exchange; permanent ID; and permanent-password authorization where enabled. These are practical results reported by the project owner; a broad independent compatibility matrix has not been published.

### Next area: Windows privileges

A standalone Windows Service with limited privileged capabilities, working alongside the user agent, is part of the design. Service privileges must not automatically be granted to every operator. Administrative windows, UAC, the secure desktop, sign-in screen, and safe delivery of system key combinations require their own protection mechanisms and must not bypass Windows security. Some of these functions have since been exercised in tested installed-service configurations; see the [Windows user guide](../user-guide/windows.md) for the current alpha status.

### History

Early ADRs and laboratory documents under `docs/security` reflect earlier design stages and do not always describe the current product. For deployment, use the installation guide and current `main` branch.
