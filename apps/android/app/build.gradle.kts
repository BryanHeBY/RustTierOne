import java.io.File

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val rusttierAbi = providers.gradleProperty("rusttierAbi").orElse("arm64-v8a")

android {
    namespace = "org.rusttier.android"
    compileSdk = 36

    defaultConfig {
        applicationId = "org.rusttier.android"
        minSdk = 24
        targetSdk = 36
        versionCode = 2
        versionName = "0.1.0"
        ndk.abiFilters += rusttierAbi.get()
        buildConfigField("boolean", "RUSTTIER_SPEED_DIAGNOSTICS",
            (providers.gradleProperty("rusttierCaptureSpeedDiagnostics").orNull == "true").toString())
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    flavorDimensions += "backend"
    productFlavors {
        create("standard") {
            dimension = "backend"
            buildConfigField("boolean", "RUSTTIER_KSU_DAEMON", "false")
        }
        create("ksu") {
            dimension = "backend"
            applicationIdSuffix = ".ksu"
            versionNameSuffix = "-ksu"
            buildConfigField("boolean", "RUSTTIER_KSU_DAEMON", "true")
        }
    }

    val keystorePath = providers.gradleProperty("rusttierKeystorePath")
        .orElse(providers.environmentVariable("RUSTTIER_KEYSTORE_PATH"))
        .orNull
        ?.takeIf { it.isNotBlank() }
    val keystorePassword = providers.gradleProperty("rusttierKeystorePassword")
        .orElse(providers.environmentVariable("RUSTTIER_KEYSTORE_PASSWORD"))
        .orNull
        ?.takeIf { it.isNotBlank() }
    val releaseKeyAlias = providers.gradleProperty("rusttierKeyAlias")
        .orElse(providers.environmentVariable("RUSTTIER_KEY_ALIAS"))
        .orNull
        ?.takeIf { it.isNotBlank() }
    val releaseKeyPassword = providers.gradleProperty("rusttierKeyPassword")
        .orElse(providers.environmentVariable("RUSTTIER_KEY_PASSWORD"))
        .orNull
        ?.takeIf { it.isNotBlank() }
    val signingValues = listOf(keystorePath, keystorePassword, releaseKeyAlias, releaseKeyPassword)
    val releaseSigningConfigured = signingValues.any { it != null }
    if (releaseSigningConfigured) {
        check(signingValues.all { it != null }) {
            "Release signing is partially configured; set all 4 of RUSTTIER_KEYSTORE_PATH, RUSTTIER_KEYSTORE_PASSWORD, RUSTTIER_KEY_ALIAS, and RUSTTIER_KEY_PASSWORD."
        }
        check(File(keystorePath!!).isFile) {
            "Release keystore not found at $keystorePath"
        }
    }

    signingConfigs {
        if (releaseSigningConfigured) {
            create("release") {
                storeFile = file(keystorePath!!)
                storePassword = keystorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
                enableV1Signing = true
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        getByName("release") {
            isMinifyEnabled = false
            if (releaseSigningConfigured) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    buildFeatures.compose = true
    buildFeatures.buildConfig = true
    androidResources {
        localeFilters += listOf("en", "zh-rCN")
        generateLocaleConfig = true
    }
    sourceSets.named("standard") {
        jniLibs.srcDir(layout.buildDirectory.dir("rusttier/jniLibs"))
    }
}

kotlin.jvmToolchain(17)

dependencies {
    implementation(project(":perapp"))
    implementation(project(":ui"))
    implementation(platform("androidx.compose:compose-bom:2026.01.01"))
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
}
