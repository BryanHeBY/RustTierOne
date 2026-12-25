import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element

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
            drawables.resolve("ic_rusttier_tab_${svg.nameWithoutExtension}.xml").writeText(buildString {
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
        svgDirectory.set(layout.projectDirectory.dir("../../../branding/navigation"))
    }
    variant.sources.res?.addGeneratedSourceDirectory(drawables, GenerateNavigationDrawables::outputDirectory)
}

kotlin.jvmToolchain(17)

dependencies {
    api(project(":perapp"))
    api(platform("androidx.compose:compose-bom:2026.01.01"))
    api("androidx.compose.foundation:foundation")
    api("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
