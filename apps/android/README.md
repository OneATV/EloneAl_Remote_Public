# EloneAl Remote — Android Host-only

**Public alpha `0.2.0-alpha.1`** · Android 10+ (API 29) · Native Kotlin.

This application **receives** remote assistance sessions from the Windows Operator. It does not initiate connections as an operator.

## Tested features

- Nine-digit permanent device ID, saved custom Relay HTTPS address and authenticated registration.
- Explicit Android MediaProjection screen sharing, E2E JPEG 256×256 changed-region updates, touch and scroll.
- Operator navigation buttons **Back / Home / Recents** placed directly below the remote phone image.
- Bidirectional file-manager transfers, browsing shared volumes, creating directories, renaming and deleting files.
- Simple home screen for the ID and screen capture, plus separate Settings and Diagnostics.
- Distinct per-session authorization of control and files. Checked by default when system permissions exist, but **every incoming session requires the Android user's deliberate approval**.
- A session approved by the user may survive pressing Home; closing the application ends screen sharing.

Android OS restrictions still apply. The file manager cannot browse other applications' private storage (including protected `Android/data` contents). Arbitrary remote typing and clipboard synchronization are intentionally disabled; the ordinary Android on-screen keyboard works through touch.

## Build

Open the `apps/android` directory in Android Studio. Use **JDK 17**, the provided Gradle wrapper and Android SDK Platform 36. Sync Gradle, select the `app` module, then build/debug the application.

On Windows, from `apps/android`:

```powershell
.\gradlew.bat :app:assembleDebug
```

Debug APK: `app/build/outputs/apk/debug/app-debug.apk`.

For public distribution, build and **sign your own release APK**. A debug APK is not a signed production release.

The new launcher icon is defined under `app/src/main/res/mipmap-anydpi-v26/` with corresponding foreground/background resources.

See [Android build and permissions](../../docs/build/android.md) for details.

## Requirements

You must configure **your own** self-hosted Relay and Authority services with real HTTPS TLS certificates. Register the Android Host, grant screen capture in the Android dialog and explicitly approve incoming operator requests. Accessibility must be enabled for remote touch. All-files access must be enabled to use the file manager, subject to Android OS and distribution-store policies.

This is an alpha product. Reliability and performance improvements remain in progress. No independent security certification is claimed.
