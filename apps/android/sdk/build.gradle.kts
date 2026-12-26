plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "org.rusttier.android.sdk"
    compileSdk = 36

    defaultConfig {
        minSdk = 24
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
    }
    testOptions.targetSdk = 36

    // Keep src/test/java strictly free of JUnit/org.json so check-hosted-port-lifecycle.sh
    // can continue compiling src/main/java + src/test/java with bare K2JVMCompiler.
    sourceSets.named("test") {
        java.srcDir("src/gradleTest/java")
    }
}

kotlin.jvmToolchain(17)

dependencies {
    api("androidx.annotation:annotation:1.9.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.2")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
}
