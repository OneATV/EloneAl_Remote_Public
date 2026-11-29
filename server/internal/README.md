# Planned server modules

- auth: user identity, MFA, token/session lifecycle
- devices: agent enrollment, ownership, key rotation
- signaling: authenticated ERCP/1 WebSocket
- sessions: grants, state, revocation, consent events
- policy: deny-by-default RBAC+ABAC
- relay: opaque UDP/TCP transport, authenticated tickets and quotas
- audit: append-only security events
- store: MySQL 8.4 LTS migrations, strict repository APIs

Modules do not exist yet. No endpoints should be added without auth checks.

## Experimental offline foundation (23.088)

`relaybuffer` now contains a **test-only-used**, in-memory bounded
two-direction byte queue with a terminal close. It is not imported by
the server executable and has no network routes. Its endpoint handles
are NOT device identities, cryptographic authorization or SessionGrants.
See [ADR-0024](../../docs/adr/0024-offline-relay-buffer.md).
The other planned modules remain unimplemented.

## Local authority storage foundation (23.094)

`authoritystate` validates a candidate logical state record and computes
only denying-state updates. No caller is connected to the running server;
no database, listener, signing or positive eligibility issuance exists.
See the 23.094 server authority foundation security document for scope.

The local Record wrapper binds a candidate 16-byte installation key to a
snapshot and checks expected key/revision before proposing a transition.
It does not allocate, authenticate, persist or authorize an installation.

MemoryStore is a bounded disconnected reference for atomic local updates.
It is not durable storage and must not be used as a production fallback.
