# Building EloneAl Remote for Windows

These instructions apply to the `main` branch and the working Windows ↔ Windows MVP.

## Requirements

- Windows x64.
- Stable Rust and Cargo, target `x86_64-pc-windows-msvc`.
- Microsoft Visual Studio Build Tools with **Desktop development with C++**, MSVC, and Windows SDK.
- Node.js with npm.
- Microsoft Edge WebView2 Runtime (usually already installed on modern Windows).
- Git and access to npm/Cargo dependencies for the initial build.

Desktop uses **Tauri 2, Rust, and Vue 3**. `apps/desktop/src-tauri` has its own Cargo workspace and `Cargo.lock`. Do not delete lockfiles just to rebuild.

## Getting `main`

From a suitable directory in PowerShell:

~~~powershell
git clone https://github.com/OneATV/EloneAl_Remote_Public.git
cd EloneAl_Remote_Public
git switch main
~~~

To update an existing local checkout:

~~~powershell
git pull --ff-only origin main
~~~

You do not need to create a new branch for an ordinary build.

## Building the product EXE

~~~powershell
cd apps/desktop
npm.cmd ci
npm.cmd run build -- --features product-runtime
~~~

This is a **command actually used** to build the Windows MVP. Using `npm.cmd` instead of `npm` is convenient when a PowerShell execution policy restricts `npm.ps1`.

Build output without an installer:

~~~text
apps/desktop/src-tauri/target/release/eloneal-desktop.exe
~~~

The npm build script runs Tauri with **`--no-bundle`**: it creates an EXE, not an MSI/NSIS installer. A separately signed installer requires packaging and code-signing configuration and a release process; none is declared ready here.

## First launch

- Run the application under the intended Windows account.
- Enter the address of **your own** server, for example `https://remote.example.com:43871` (illustrative, not a live service).
- Two PCs must have distinct device identities. Do not copy Windows DPAPI-protected identity data from one computer to another.
- Enable permanent-password access without approval only on a trusted device.

The project owner or administrator performs builds and launches. Historical laboratory stages are not required for normal product builds. See the [user guide](../user-guide/windows.md) for current limitations affecting UAC and administrative windows.

## Second edition: Host (incoming connections only)

For computers that only need to provide access rather than control another computer, build Host from the same sources:

~~~powershell
cd apps/desktop
npm.cmd ci
npm.cmd run build -- --features product-runtime,host-only
Copy-Item .\src-tauri\target\release\eloneal-desktop.exe .\src-tauri\target\release\eloneal-host.exe -Force
~~~

The **Other Computer** form is hidden. Native commands that would request outbound connections, send input to another computer, select its monitor, request frames, send files, or enter its access password are rejected. **Its own ID, incoming requests, permanent password, receiving files, sharing its own screen, and the session termination button remain available.**

Tauri currently produces the same initial EXE filename for both configurations. Renaming a built file does not create an installer; save `eloneal-host.exe` before building Full Operator. The project owner checks both builds on Windows.

## Automatically generating a Host EXE to send to customers

To create **one ready-to-run Host EXE with an embedded server address** through a button in Full Operator, build the **Operator edition with the embedded Host template**:

~~~powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-support-distribution.ps1
~~~

The script builds all three Windows editions (Operator, compact Host-only, and Host Standard) and embeds the compact Host executable inside the Operator build. Outputs: `eloneal-operator.exe`, `eloneal-host.exe`, and `eloneal-host-standard.exe` in `apps/desktop/src-tauri/target/release/`. The generated profile is appended within the finished EXE; no separate JSON or README is created. Development tools are only required for the build. See the [step-by-step guide](host-package.md). The regular `npm.cmd run build -- --features product-runtime` command keeps the previous Full Operator behavior without the embedded template.

**Temporary Host IDs:** only Host EXEs generated for a customer using the button request a 24-hour ID lifetime. This requires server support for temporary registration and MySQL migration `0004_quick_device_expiry`. **Independently built Host-only** receives a permanent ID, just like Full Operator; outbound control is still disabled.

## Third edition: Host Standard — familiar UI, incoming only

Alongside compact **Host-only**, there is a separate **Host Standard** edition. It uses the same two-column interface as Full Operator, with familiar settings, ID, and connection status. The second column displays incoming remote assistance rather than a form for connecting to another PC. No mode switch is needed inside the application.

Host Standard preserves **all technical Host-only restrictions**: it cannot request outbound sessions, view another screen, send keyboard/mouse input to another session, send files as an operator, or generate Host packages. Incoming requests, consent, screen sharing from this device, a permanent password, receiving files, and session termination remain available.

Host Standard is included in `scripts/build-support-distribution.ps1`. To build this edition **by itself**, run the following from the repository root:

~~~powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-host-standard.ps1
~~~

Or from `apps/desktop`:

~~~powershell
npm.cmd ci
npm.cmd run build -- --features product-runtime,host-standard
Copy-Item .\src-tauri\target\release\eloneal-desktop.exe .\src-tauri\target\release\eloneal-host-standard.exe -Force
~~~

Output: `apps/desktop/src-tauri/target/release/eloneal-host-standard.exe`. By default this is a standalone EXE without an installer; the project owner builds and runs it on Windows.

**No shared identity** is used with the compact Host. Even if their EXEs are in the same folder, Host Standard gets its own `%LOCALAPPDATA%\EloneAl\Remote\Hosts\standalone-standard-...\` directory. Previously generated packages with an external `eloneal-host.json` likewise use isolated storage. **Host Standard always registers a permanent ID**, just like Full Operator, even if an old profile file exists. Neither a seven-day nor a 24-hour limit applies: ordinary restarts do not expire its ID. Its restrictions concern outbound control only.

The Operator's **Create Host for Customer** button **generates a compact Host EXE**. Host Standard can be built with the combined Windows distribution script or separately; the generator's behavior is unchanged.
