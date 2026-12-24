import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element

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

// Generate Android's native vectors from the same paths the desktop embeds.
abstract class GenerateNavigationDrawables : DefaultTask() {
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val svgDirectory: DirectoryProperty

    @get:OutputDirectory
    abstract val outputDirectory: DirectoryProperty

    @TaskAction
    fun generate() {
        val drawables = outputDirectory.dir("drawable").get().asFile
        drawables.deleteRecursively()
        drawables.mkdirs()
        val parser = DocumentBuilderFactory.newInstance().apply {
            setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        }.newDocumentBuilder()
        for (svg in svgDirectory.get().asFile.listFiles().orEmpty().filter { it.extension == "svg" }) {
            val icon = parser.parse(svg).documentElement
            val paths = (0 until icon.childNodes.length)
                .mapNotNull { icon.childNodes.item(it) as? Element }
            check(icon.tagName == "svg" && icon.getAttribute("viewBox") == "0 0 24 24" &&
                icon.getAttribute("fill") == "none" && icon.getAttribute("stroke") == "currentColor" &&
                paths.isNotEmpty() && paths.all { it.tagName == "path" && it.attributes.length == 1 && it.hasAttribute("d") }) {
                "Expected a 24 × 24 line icon containing only SVG paths in ${svg.name}"
            }
            drawables.resolve("ic_tab_${svg.nameWithoutExtension}.xml").writeText(buildString {
                appendLine("""<vector xmlns:android="http://schemas.android.com/apk/res/android" """)
                appendLine("""    android:width="24dp" android:height="24dp" android:viewportWidth="24" android:viewportHeight="24">""")
                for (path in paths) {
                    appendLine("""    <path android:strokeColor="#FF000000" android:strokeWidth="${icon.getAttribute("stroke-width")}"""")
                    appendLine("""        android:strokeLineCap="${icon.getAttribute("stroke-linecap")}" android:strokeLineJoin="${icon.getAttribute("stroke-linejoin")}"""")
                    appendLine("""        android:pathData="${path.getAttribute("d")}" />""")
                }
                appendLine("</vector>")
            })
        }
    }
}

androidComponents.onVariants { variant ->
    val drawables = tasks.register<GenerateNavigationDrawables>(
        "generate${variant.name.replaceFirstChar(Char::uppercaseChar)}NavigationDrawables",
    ) {
        svgDirectory.set(rootProject.layout.projectDirectory.dir("../../branding/navigation"))
    }
    variant.sources.res?.addGeneratedSourceDirectory(drawables, GenerateNavigationDrawables::outputDirectory)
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
