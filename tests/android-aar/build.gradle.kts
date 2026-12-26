// Added only to the unpacked SDK examples by tests/android-sdk.sh. Do not
// put a source project or a local Maven repository on the test classpath.
plugins {
    id("org.jetbrains.kotlin.jvm")
}

kotlin.jvmToolchain(17)

dependencies {
    testImplementation(fileTree("libs") { include("*.jar") })
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.2")
    testImplementation(files(System.getenv("ANDROID_HOME") + "/platforms/android-36/android.jar"))
}

// Match the SDK module's test visibility for the retirement and switch tests.
// The adapter tests continue to consume the public sdk-ui API.
tasks.compileTestKotlin {
    friendPaths.from(layout.projectDirectory.file("libs/sdk.jar"))
}

tasks.test {
    filter {
        includeTestsMatching("org.rusttier.android.*")
        isFailOnNoMatchingTests = true
    }
}
