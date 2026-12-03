# EloneAl Remote — Security Architecture and Trust Boundaries

**Windows MVP `0.1.0-alpha.9`, based on the project's source code and engineering documentation, December 3, 2026.** This is not an independent cryptographic audit.

## Components

1. **Operator:** the local user authorized to initiate requests and control a remote session.
2. **Host:** the remote device; handles permission requests, captures the screen, and applies input commands where permitted.
3. **Relay:** transports and routes connections between endpoints; it does not independently grant remote-control permission.
4. **Authority:** independent trust logic for issuing/renewing permissions and checking participants.
5. **MySQL 8.4:** stores registration and server-side data.

## Protected connections

Under the architecture, devices are identified not only by nine-digit IDs but also by cryptographic keys. Windows protects locally stored key material with DPAPI. Connections to server endpoints use TLS; the Relay-mediated path is designed to include a separate TLS channel between Operator and Host with participant and context validation. Authorization and consent are implemented separately from data forwarding.

The presence of a protocol and cryptographic libraries **does not by itself prove** that every Relay configuration is unable to inspect payload data. Such a claim requires verification of certificates, TLS termination points, and all input/screen/file channels in a specific release.

## Session access

The Host may approve requests manually. In regular editions, policy may allow access using a permanent password. A **generated Temporary Host** does not support a permanent password and asks for consent on every connection; its device ID expires 24 hours after initial registration. This is **not the validity period of an individual Authority permission**.

Termination and revocation should stop screen capture, remote control, clipboard, and file operations. A precise independently measured upper bound for stopping all operations has not been published for `alpha.9`.

## Local privileges and distribution

The installed Windows Service and a portable Host have different secure-desktop capabilities. A generated Host EXE contains the selected server address and a unique package ID, **but no passwords or private keys**. An embedded profile is not a substitute for code signing: each distributed build needs independently verifiable integrity and provenance.

See [SECURITY.md](../../SECURITY.md) for additional questions and limitations.
