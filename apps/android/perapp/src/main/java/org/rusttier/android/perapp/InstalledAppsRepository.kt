// Enumerate installed Android packages safely off the main thread for per-app pickers.
package org.rusttier.android.perapp

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Metadata for one installed Android application shown in a per-app picker. */
data class InstalledApp(
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
    val hasLauncher: Boolean = false,
)

/** Abstraction over installed-app lookup so hosts and tests can substitute custom catalogs. */
interface AppCatalog {
    suspend fun loadApps(): List<InstalledApp>
    suspend fun installedPackageNames(): Set<String>
    suspend fun loadIcon(packageName: String): Drawable?
}

/**
 * Default [AppCatalog] backed by Android's [PackageManager].
 *
 * Icons are fetched lazily per row rather than eagerly across all packages, and
 * OEM IPC failures degrade gracefully to empty results instead of crashing callers.
 */
class InstalledAppsRepository(private val context: Context) : AppCatalog {
    private val packageManager: PackageManager get() = context.packageManager

    override suspend fun loadApps(): List<InstalledApp> = withContext(Dispatchers.IO) {
        val infos = try {
            if (Build.VERSION.SDK_INT >= 33) {
                packageManager.getInstalledApplications(
                    PackageManager.ApplicationInfoFlags.of(PackageManager.GET_META_DATA.toLong()),
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getInstalledApplications(PackageManager.GET_META_DATA)
            }
        } catch (_: Exception) {
            return@withContext emptyList()
        }

        val launcherPackages = try {
            val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            val activities = if (Build.VERSION.SDK_INT >= 33) {
                packageManager.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                packageManager.queryIntentActivities(intent, 0)
            }
            activities.mapNotNullTo(HashSet()) { it.activityInfo?.packageName }
        } catch (_: Exception) {
            emptySet()
        }

        infos.asSequence()
            .map { info ->
                InstalledApp(
                    packageName = info.packageName,
                    label = runCatching {
                        packageManager.getApplicationLabel(info).toString()
                    }.getOrDefault(info.packageName),
                    isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                    hasLauncher = info.packageName in launcherPackages,
                )
            }
            .distinctBy(InstalledApp::packageName)
            .sortedWith(compareBy({ it.label.lowercase() }, { it.packageName }))
            .toList()
    }

    /**
     * Return every package known to [PackageManager], including disabled and archived packages,
     * so ghost pruning never drops transiently disabled selections.
     *
     * An empty set means enumeration failed; callers must skip pruning in that case.
     */
    override suspend fun installedPackageNames(): Set<String> = withContext(Dispatchers.IO) {
        var flags = (
            PackageManager.GET_META_DATA or
                PackageManager.MATCH_DISABLED_COMPONENTS or
                PackageManager.MATCH_DISABLED_UNTIL_USED_COMPONENTS
            ).toLong()
        if (Build.VERSION.SDK_INT >= 35) {
            flags = flags or PackageManager.MATCH_ARCHIVED_PACKAGES
        }
        try {
            val packages = if (Build.VERSION.SDK_INT >= 33) {
                packageManager.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags))
            } else {
                @Suppress("DEPRECATION")
                packageManager.getInstalledPackages(flags.toInt())
            }
            packages.mapTo(HashSet()) { it.packageName }
        } catch (_: Exception) {
            emptySet()
        }
    }

    override suspend fun loadIcon(packageName: String): Drawable? = withContext(Dispatchers.IO) {
        try {
            packageManager.getApplicationIcon(packageName)
        } catch (_: Exception) {
            null
        }
    }
}
