plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val rusttierAbi: String by gradle.extra

android {
    namespace = "org.rusttier.example.compose"
    compileSdk = 36
    defaultConfig {
        minSdk = 33
        targetSdk = 36
        // AndroidX ships additional ABIs without a matching RustTier JNI library.
        ndk.abiFilters += rusttierAbi
    }
    packaging.jniLibs.keepDebugSymbols += "**/libRustTierOneJNI.so"
    sourceSets["main"].java.srcDir("../common")
    buildFeatures.compose = true
    buildTypes.named("release") {
        isMinifyEnabled = true
        proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
        signingConfig = signingConfigs.getByName("debug") // Local example only.
    }
}

kotlin.jvmToolchain(17)

dependencies {
    implementation(libs.hosted.ui)
    runtimeOnly(libs.hosted.jni)
    implementation("androidx.activity:activity-compose:1.13.0")
}
