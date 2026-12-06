# EloneAl Remote for macOS

Tauri 2 / Vue 3 desktop application with the shared native Rust agent.
All incoming and outgoing connections use the existing self-hosted Relay,
Authority and mutually authenticated E2E protocol. macOS permissions are
never bypassed. There is no daemon, launch agent or automatic OS startup.

## Full operator build

```bash
cd apps/macos
npm install
npm run build -- --target aarch64-apple-darwin --bundles app
```

Output: `src-tauri/target/aarch64-apple-darwin/release/bundle/macos/EloneAl Remote.app`.

## Independent Host-only build

The receiving-only macOS application has no outgoing connection UI,
and its native Tauri commands refuse outgoing requests, remote input and
operator sessions. It uses a separate bundle identifier, Keychain service
and on-disk identity cache, so installing it alongside the full operator
does not reuse or collide with the full version's device ID.

**The Relay address is now configured inside Host-only.** Every build is
server-independent and can be distributed unchanged:

```bash
cd apps/macos
npm install
npm run build:host
```

To target an Intel Mac, pass the Rust target after `--`:

```bash
npm run build:host -- x86_64-apple-darwin
```

Output: `src-tauri/target/<target>/release/bundle/macos/EloneAl Remote Host.app`.

On the **first launch**, open Settings, enter the HTTPS address of **your own**
Relay (for example `https://remote.example.com:43871`), and select
**Save server**. Host-only stores that origin locally in
`~/Library/Application Support/EloneAl/RemoteHost/relay-origin.txt`.
It then prepares the separate Host-only Keychain device identity, registers
the permanent device ID, enrolls with Authority and starts receiving support
requests. Later launches reuse the saved address automatically.

The user can change the server in Settings without rebuilding. Changing
servers ends the previous active session, discards the previous visible ID
and re-registers against the selected new server. Each server assigns its
own ID, and certificate/deployment trust stays bound to its origin.
A changed pinned deployment on the **same** server must not be silently
accepted. The app retries transient connection errors while open.

macOS Screen Recording and Accessibility permissions are **not** requested
automatically: use the visible buttons in Host to authorize each permission
through macOS. Without these permissions the Host cannot grant remote
screen/control access. Other Keychain or file-dialog prompts, if required
by macOS, appear as part of the corresponding operation.

The Host may optionally store an Argon2 verifier in its own Keychain for
password-based unattended consent while the app is running. It never
stores the plaintext password or passes the password to Relay/Authority.

**No background service**: closing the app ends its ability to accept
connections. A Host-only build is a permanent-ID application, *not*
a 24-hour temporary Host package.

Do not commit deployment-specific secrets, private keys, passwords,
or CA material. The Host-only build has no embedded server address;
each user chooses an HTTPS Relay in the application's Settings.

## Desktop image formats

The existing E2E media channel transports ordered, encrypted 256×256 tiles:
`ERS3` means lossless WebP (existing Windows and modern macOS Hosts),
and `ERS4` means JPEG (legacy macOS Hosts, quality 92). Both retain
the same bounds, request binding, Authority lease and sequence checks.
Windows and macOS operator builds from this revision accept both variants.

On macOS 11+, WKWebView draws the original WebP/JPEG tiles directly,
without the former WebP-to-PNG transcode. On macOS 10.x the operator
passes JPEG directly and converts incoming WebP to JPEG locally for
legacy WKWebView. A legacy Host emits JPEG based on the running macOS
version, *not* on the CPU architecture. This does not by itself
establish compatibility of the entire application with macOS 10.13.6.

**Upgrade operator clients before connecting to legacy macOS Hosts
that emit ERS4 JPEG.** Previous operator binaries only understand
ERS3 WebP, and cannot decode the new JPEG stream. Windows Host output
remains unchanged. The Relay and Authority services require no change.

## Intel / macOS High Sierra 10.13.6 build

The Apple Silicon build is not suitable for old Intel Macs.
Tauri's macOS deployment floor is set to **10.13** in `tauri.conf.json`.
Both legacy scripts set `MACOSX_DEPLOYMENT_TARGET=10.13`, compile for
`x86_64-apple-darwin`, and downlevel the Vite UI to Safari **11.1**.
The regular Apple Silicon build keeps the modern frontend target.

**On the developer Mac** (not on the old High Sierra computer):

```bash
cd ~/source/repos/EloneAl_Remote/apps/macos
rustup target add x86_64-apple-darwin
npm install
npm run build:legacy
npm run build:host:legacy
```

The two separate outputs are:

- `src-tauri/target/x86_64-apple-darwin/release/bundle/macos/EloneAl Remote.app` — full operator
- `src-tauri/target/x86_64-apple-darwin/release/bundle/macos/EloneAl Remote Host.app` — receiving-only Host

Copy the desired complete `.app` bundle to the Intel Mac. No Node.js,
Rust, or build tools are required on the recipient Mac.

High Sierra uses the legacy CoreGraphics screen capture path and JPEG
(`ERS4`) for outgoing tiles. On High Sierra, there is no separate system
Screen Recording TCC grant like in modern macOS; Accessibility still needs
the user's consent in **System Preferences → Security & Privacy → Privacy
→ Accessibility**. This may require restarting the app. No background
service or automatic permission bypass is introduced.

The running OS version, not architecture, chooses the image codec.
The operator can receive both ERS3 WebP and ERS4 JPEG; the older
WKWebView receives JPEG rather than WebP.

**Compatibility limitation:** A 10.13 deployment target and Safari 11.1
build do not certify every transitive native dependency or runtime API
on High Sierra. Actual launch, certificate trust, screen capture, input,
and the JPEG path must be confirmed on the physical 10.13.6 Mac.
Install available Safari/High Sierra updates before checking the UI
if the installed WKWebView lacks modern module support.
Upgraded Windows/macOS operators are required to view JPEG Hosts.
