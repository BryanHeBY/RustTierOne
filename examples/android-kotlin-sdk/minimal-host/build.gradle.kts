plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val rusttierAbi: String by gradle.extra

android {
    namespace = "org.rusttier.example.minimal"
    compileSdk = 36
    defaultConfig {
        minSdk = 33
        targetSdk = 36
        ndk.abiFilters += rusttierAbi
    }
    packaging.jniLibs.keepDebugSymbols += "**/libRustTierOneJNI.so"
    sourceSets["main"].java.srcDir("../common")
    buildTypes.named("release") {
        isMinifyEnabled = true
        proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
        signingConfig = signingConfigs.getByName("debug") // Local example only.
    }
}

kotlin.jvmToolchain(17)

dependencies {
    implementation(libs.hosted.sdk)
    runtimeOnly(libs.hosted.jni)
}
