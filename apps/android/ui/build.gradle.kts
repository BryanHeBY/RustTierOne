plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "org.rusttier.android.ui"
    compileSdk = 36

    defaultConfig {
        minSdk = 24
    }

    buildFeatures.compose = true
}

kotlin.jvmToolchain(17)

dependencies {
    api(project(":perapp"))
    api(platform("androidx.compose:compose-bom:2026.01.01"))
    api("androidx.compose.foundation:foundation")
    api("androidx.compose.material3:material3")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    testImplementation("junit:junit:4.13.2")
}
