plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "ru.eloneal.remote.host"
    compileSdk = 36

    defaultConfig {
        applicationId = "ru.eloneal.remote.host"
        minSdk = 29
        targetSdk = 35
        versionCode = 2
        versionName = "0.2.0-alpha.1"
    }

    // bcprov, bcutil and bctls each include their own META-INF/LICENSE.md.
    // These are distribution license resources, not Android runtime files.
    // Keep all dependencies; only omit the duplicate APK resource path.
    packaging {
        resources {
            excludes += "META-INF/LICENSE.md"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlin {
        compilerOptions {
            jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        }
    }
}

// Pure Ed25519 registration signing matching the existing Rust protocol.
// This does not install a global JCA security provider.
dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("org.bouncycastle:bctls-jdk18on:1.87")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
}
