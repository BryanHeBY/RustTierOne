import com.android.build.api.dsl.LibraryExtension
import org.gradle.api.publish.maven.tasks.PublishToMavenRepository

plugins {
    id("com.android.application") version "8.13.2" apply false
    id("com.android.library") version "8.13.2" apply false
    id("org.jetbrains.kotlin.android") version "2.2.0" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.2.0" apply false
}

// Stage only the release variants, with the two Hosted JNI libraries that CI
// has already checked. Other builds do not require the publication properties.
val sdkVersion = providers.gradleProperty("rusttierSdkVersion").orNull
val hostedJni = providers.gradleProperty("rusttierHostedJniDir").orNull?.takeIf(String::isNotBlank)?.let(::file)
val mavenRepo = providers.gradleProperty("rusttierMavenRepo").orNull?.takeIf(String::isNotBlank)?.let(::file)
val verifySdkInputs = tasks.register("verifyRustTierSdkInputs") {
    doLast {
        require(sdkVersion != null && sdkVersion.matches(Regex("""\d+\.\d+\.\d+"""))) {
            "Set -PrusttierSdkVersion to the workspace version"
        }
        require(mavenRepo != null) { "Set -PrusttierMavenRepo to a local staging directory" }
        require(hostedJni != null) { "Set -PrusttierHostedJniDir to the verified Hosted JNI directory" }
        val expected = setOf("arm64-v8a/libRustTierOneJNI.so", "x86_64/libRustTierOneJNI.so")
        val actual = hostedJni.walkTopDown().filter { it.isFile && it.extension == "so" }
            .map { it.relativeTo(hostedJni).invariantSeparatorsPath }.toSet()
        require(actual == expected && actual.all { hostedJni.resolve(it).length() > 0 }) {
            "Expected both non-empty Hosted JNI libraries under $hostedJni, found $actual"
        }
    }
}
val publishSdk = tasks.register("publishRustTierSdk") {
    group = "publishing"
    description = "Stage the Android SDK, UI and per-ABI Hosted JNI AARs in a local Maven repository."
    dependsOn(verifySdkInputs)
}

if (sdkVersion != null && hostedJni != null && mavenRepo != null) {
    configure(listOf(":perapp", ":sdk", ":ui", ":sdk-ui", ":jni-arm64-v8a", ":jni-x86_64").map(::project)) {
        pluginManager.withPlugin("com.android.library") {
            apply(plugin = "maven-publish")
            group = "org.rusttier"
            version = sdkVersion
            val module = "rusttier-android-${project.name}"
            extensions.configure<LibraryExtension> {
                if (project.name.startsWith("jni-")) {
                    publishing.singleVariant("release")
                    // ndk.abiFilters does not filter prebuilt jniLibs in library AARs.
                    val abi = project.name.removePrefix("jni-")
                    val stage = tasks.register<Sync>("stageHostedJni") {
                        dependsOn(verifySdkInputs)
                        from(hostedJni) { include("$abi/libRustTierOneJNI.so") }
                        into(layout.buildDirectory.dir("hostedJni"))
                    }
                    tasks.matching { it.name == "preReleaseBuild" }.configureEach { dependsOn(stage) }
                    sourceSets.named("release") { jniLibs.srcDir(layout.buildDirectory.dir("hostedJni")) }
                    packaging.jniLibs.keepDebugSymbols += "**/libRustTierOneJNI.so"
                } else {
                    publishing.singleVariant("release") { withSourcesJar() }
                }
            }
            extensions.configure<PublishingExtension> {
                repositories.maven {
                    name = "rustTier"
                    url = mavenRepo.toURI()
                }
                publications.create<MavenPublication>("release") {
                    artifactId = module
                    // AGP exposes the selected component after project evaluation.
                    afterEvaluate { from(components["release"]) }
                }
            }
            // Never attach a future remote repository to the staging task.
            val staging = tasks.withType<PublishToMavenRepository>().matching {
                it.name == "publishReleasePublicationToRustTierRepository"
            }
            staging.configureEach { dependsOn(verifySdkInputs) }
            publishSdk.configure { dependsOn(staging) }
        }
    }
}
