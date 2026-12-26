import groovy.json.JsonSlurper

pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android(\\..*)?")
                includeGroupByRegex("com\\.google\\.testing(\\..*)?")
                includeGroupByRegex("androidx(\\..*)?")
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
        // Resolve RustTier exclusively from the unpacked release.
        exclusiveContent {
            forRepository {
                maven {
                    url = uri(settingsDir.resolve("../maven"))
                    metadataSources { gradleMetadata() }
                }
            }
            filter { includeGroup("org.rusttier") }
        }
        google()
        if (providers.gradleProperty("rusttierCentralMirror").orNull == "true") {
            maven("https://maven-central.storage-download.googleapis.com/maven2/")
        } else {
            mavenCentral()
        }
    }
    versionCatalogs {
        create("libs") {
            val manifest = JsonSlurper().parse(settingsDir.resolve("../manifest.json")) as Map<*, *>
            val sdkVersion = manifest["version"] as String
            val sdkAbi = manifest["abi"] as String
            require(sdkAbi in setOf("arm64-v8a", "x86_64")) { "Unsupported RustTier ABI: $sdkAbi" }
            gradle.extra["rusttierAbi"] = sdkAbi
            library("hosted-sdk", "org.rusttier", "rusttier-android-sdk").version(sdkVersion)
            library("hosted-ui", "org.rusttier", "rusttier-android-sdk-ui").version(sdkVersion)
            library("hosted-jni", "org.rusttier", "rusttier-android-jni-$sdkAbi").version(sdkVersion)
        }
    }
}

rootProject.name = "RustTierAndroidExamples"
include(":minimal-host", ":compose-host")
