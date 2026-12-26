pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android(\\..*)?")
                includeGroupByRegex("androidx(\\..*)?")
                includeGroupByRegex("com\\.google\\.testing(\\..*)?")
            }
        }
        if (providers.gradleProperty("rusttierCentralMirror").orNull == "true") {
            maven("https://maven-central.storage-download.googleapis.com/maven2/")
        } else {
            mavenCentral()
        }
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        if (providers.gradleProperty("rusttierCentralMirror").orNull == "true") {
            maven("https://maven-central.storage-download.googleapis.com/maven2/")
        } else {
            mavenCentral()
        }
    }
}

rootProject.name = "RustTierOneAndroid"
include(":app", ":perapp", ":sdk", ":ui", ":sdk-ui")
include(":port-control-test")
// These packaging-only projects need the externally built Hosted libraries.
if (providers.gradleProperty("rusttierHostedJniDir").isPresent) {
    include(":jni-arm64-v8a", ":jni-x86_64")
}
