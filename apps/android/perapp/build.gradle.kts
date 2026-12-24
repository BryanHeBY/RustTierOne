plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "org.rusttier.android.perapp"
    compileSdk = 36

    defaultConfig {
        minSdk = 24
    }
}

kotlin.jvmToolchain(17)

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
