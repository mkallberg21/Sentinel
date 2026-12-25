// Sentinel SDK for institutions' own apps (docs/SDK.md): the shared core, its Kotlin
// bindings and a small API. Built from the same generated sources as the app
// (scripts/build-android.sh copies them here).
plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.projectrobz.sentinel.sdk"
    compileSdk = 36

    defaultConfig {
        minSdk = 29
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }
    lint {
        lintConfig = file("lint.xml")
        abortOnError = true
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    sourceSets {
        getByName("main") {
            java.srcDir("build/generated/uniffi")
            jniLibs.srcDir("build/generated/jniLibs")
        }
    }
}

dependencies {
    api("net.java.dev.jna:jna:5.15.0@aar")
}
