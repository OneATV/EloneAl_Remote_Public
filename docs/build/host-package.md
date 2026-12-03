# Generating a Ready-to-Run Host EXE from Full Operator

The Full Operator edition of EloneAl Remote includes a **Create Host for Customer** button. It generates **one Windows EXE** already configured for the selected HTTPS server. No ZIP, README, or external JSON file is required.

## Building Operator with the generator

From the repository root in PowerShell:

~~~powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-support-distribution.ps1
~~~

This script builds a separate Host-only client with Rust/Tauri and embeds the resulting EXE into the Full Operator edition. Build tools are only needed on the developer's machine; operators and customers do not need a compiler.

Results in `apps/desktop/src-tauri/target/release/`:

- **`eloneal-operator.exe`** — Full Operator with a working Host generator button.
- **`eloneal-host.exe`** — independent, unconfigured Host-only build with a permanent ID.

## Using the button

1. Start `eloneal-operator.exe`.
2. Open Settings and find **Create Host for Customer**. The operator's current server is selected by default.
3. Click **Create EXE** and save `EloneAl-Remote-Host.exe`.
4. Send the customer **only this one file**. The application does not send an email automatically.
5. The customer runs the EXE. The application uses the embedded server address and creates its own local keys and ID on that computer.
6. The customer shares their ID with the operator and **manually approves every incoming request**. This edition does not support a permanent password.

A newly generated package does **not** require extraction or an adjacent `eloneal-host.json` file.

## How configuration is embedded

The generator appends a small JSON profile to the original PE EXE, containing a version, HTTPS server address, and random 128-bit `package_id`. These values are stored **inside the EXE itself**, with an SHA-256 integrity check for detecting corruption. Host reads the profile from its own executable at startup.

This mechanism is not a digital signature: someone with permission to modify the EXE can technically alter it. The server still checks identities, certificates, and permissions before granting access.

**The EXE does not contain** passwords, private keys, identities from other devices, private-key-bearing certificates, or a previously registered ID. A new identity and certificates are generated and saved locally under Windows DPAPI.

Every generated EXE has its own `package_id`. Therefore, Hosts from different packages do not share keys, TLS material, passwords, settings, or received-file directories, even on the same Windows computer:

- Data: `%LOCALAPPDATA%\EloneAl\Remote\Hosts\<package_id>\`
- Received files: `%USERPROFILE%\Downloads\EloneAl Remote\Hosts\<package_id>\`

Host cannot initiate outbound remote sessions or control other computers. **Permanent passwords are disabled in generated Hosts at the native-agent level; each connection requires manual consent.** The server address embedded in the profile cannot be changed in the UI.

## ID lifetime and server compatibility

**Only Hosts created for customers using the generator button** request a temporary ID valid for **24 hours from first registration**. A permanent password is not available, and every incoming session requires approval. Reconnecting does not extend the lifetime. To continue providing support, the operator generates a new EXE. Previously issued IDs keep their original server-recorded expiry, without retroactive shortening.

The lifetime is set by the server during registration, not embedded in the EXE. The server must support the corresponding API and have the MySQL migration `0004_quick_device_expiry.up.sql` applied. Do not reapply a migration already installed. Normal Full Operator, independently built Host-only, and Host Standard all have permanent IDs.

Expired Host data on the receiving computer is not automatically deleted.

## Compatibility and limitations

Previously generated ZIP packages containing `eloneal-host.json` can still be recognized by older-format Hosts. **New packages no longer generate ZIP archives or external JSON.** When an embedded profile is present, it takes precedence over an old JSON profile.

WebView2 Runtime and a valid server TLS certificate are still required. No extra root certificates should have to be installed. The distribution does not yet create MSI/NSIS installers or install a Windows Service.

**Code-signing note:** embedding a different profile changes the EXE bytes. Once code signing is supported, each generated EXE must be signed after its profile has been inserted.

## Host Standard

**Host Standard** is a separate edition that looks like Full Operator but does not permit outbound control. It has a permanent ID. The generator currently uses the compact Temporary Host instead. See the [Windows build guide](windows.md) for Host Standard.
