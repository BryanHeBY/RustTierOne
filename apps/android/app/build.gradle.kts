plugins {
    id("com.android.application") version "8.13.2"
    id("org.jetbrains.kotlin.android") version "2.2.0"
    id("org.jetbrains.kotlin.plugin.compose") version "2.2.0"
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
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildFeatures.compose = true
    androidResources {
        localeFilters += listOf("en", "zh-rCN")
        generateLocaleConfig = true
    }
    sourceSets.named("main") {
        jniLibs.srcDir(layout.buildDirectory.dir("rusttier/jniLibs"))
    }
}

kotlin.jvmToolchain(17)

dependencies {
    implementation(platform("androidx.compose:compose-bom:2026.01.01"))
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
}
