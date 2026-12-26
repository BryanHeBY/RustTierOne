plugins {
    id("org.jetbrains.kotlin.jvm")
}

kotlin {
    jvmToolchain(17)
    // Compile whole production files in the test source set only. Android, the
    // installed session and the asynchronous lane have test doubles here.
    sourceSets.named("test") {
        kotlin.srcDir("../sdk/src/main/java")
        kotlin.include("android/**", "org/rusttier/android/*Test.kt", "org/rusttier/android/*Fixture.kt")
        kotlin.include(
            listOf(
                "HostedPortForwardingControl", "HostedPortAttemptState", "HostedPortPreferenceStore",
                "RustTierPortDraftStore", "PortSourceSubnets", "HostedPortActor", "HostedPortReplyScope",
                "HostedRouteContract", "RustTierAndroidRoutePlanner",
                "HostedServiceForwardingHost", "HostedServiceForwardingAdapter", "HostedServicePortNativeReadback",
                "HostedServicePortActorBoundary", "HostedServicePortApplication", "HostedServicePortEvidence",
                "HostedServiceRegistrationRegistry", "HostedServiceEvidenceOwnerRead",
            ).map { "org/rusttier/android/$it.kt" },
        )
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
}
