# Build the Android Host-only application

Applies to EloneAl Remote **0.2.0-alpha.1**.

## Prerequisites

- Android Studio with Android SDK Platform **36** and installed Build Tools.
- **JDK 17** for the Android Gradle Plugin and Kotlin build.
- The checked-in Gradle 8.13 wrapper. No private server or certificate files are required to compile.

Open `apps/android` as the **Android Studio project root**, not the monorepo's root directory. Allow Gradle synchronization.

On Windows, you may also run:

```powershell
cd apps/android
.\gradlew.bat :app:assembleDebug
```

The debug APK is `apps/android/app/build/outputs/apk/debug/app-debug.apk`. To distribute a public release, use Android Studio's signed APK workflow with your own signing key; **do not publish a debug build as a production release**.

## First run

1. Open Settings in the Android app and enter the HTTPS address of **your own** Relay. Example only: `https://remote.example.com:43871`.
2. Save it and register the permanent nine-digit ID. The address and device identity are stored on that Android device.
3. Enable Android Accessibility for EloneAl Remote if remote control will be used. Enable **All files access** only if bidirectional shared-storage file management is desired.
4. On the main screen select **Allow screen sharing** and accept the native Android system prompt.
5. Connect from Windows Operator using the displayed ID. Review and approve the incoming request **on the Android device**.

Android Host-only does not automatically approve inbound sessions, even if the control/file-sharing boxes are already ticked. It does not support arbitrary physical-keyboard injection or clipboard synchronization.

An approved session may remain active while the user presses Home. Closing the application ends MediaProjection capture and withdraws the remote session. Android limits protected directories regardless of user-granted shared-storage permissions.

## Distribution notes

The app targets API 35 and uses Android's special `MANAGE_EXTERNAL_STORAGE` permission for its file manager. Store publication, including Google Play, may impose eligibility and disclosure requirements for broad file access. This GitHub source preview does not constitute Play Store approval.

See [Android Host-only README](../../apps/android/README.md) and [server setup](../installation/server-ubuntu.md).
