// Safely apply a PerAppPolicy to Android's VpnService.Builder without empty-allowlist widening.
package org.rusttier.android.perapp

import android.content.pm.PackageManager
import android.net.VpnService

/** Summary of packages accepted or skipped while configuring a [VpnService.Builder]. */
data class VpnFilterOutcome(
    val mode: PerAppMode,
    val appliedPackages: List<String>,
    val missingPackages: List<String>,
)

object VpnBuilderPolicyHelper {
    /**
     * Apply [policy] to an Android [VpnService.Builder].
     *
     * Missing packages are skipped via [PackageManager.NameNotFoundException].
     * In [PerAppMode.Allow], if none of the configured packages are installed,
     * this throws [IllegalStateException] instead of letting Android interpret an
     * empty allowlist as "all apps".
     */
    fun applyToVpnBuilder(builder: VpnService.Builder, policy: PerAppPolicy): VpnFilterOutcome =
        apply(
            policy = policy,
            addAllowed = { pkg ->
                try {
                    builder.addAllowedApplication(pkg)
                    true
                } catch (_: PackageManager.NameNotFoundException) {
                    false
                }
            },
            addDisallowed = { pkg ->
                try {
                    builder.addDisallowedApplication(pkg)
                    true
                } catch (_: PackageManager.NameNotFoundException) {
                    false
                }
            },
        )

    /** Pure overload usable in JVM unit tests without Android framework mocks. */
    fun apply(
        policy: PerAppPolicy,
        addAllowed: (String) -> Boolean,
        addDisallowed: (String) -> Boolean,
    ): VpnFilterOutcome {
        val canonical = policy.normalized()
        if (canonical.mode == PerAppMode.All || canonical.packages.isEmpty()) {
            return VpnFilterOutcome(PerAppMode.All, emptyList(), emptyList())
        }
        val applied = ArrayList<String>()
        val missing = ArrayList<String>()
        val installer = when (canonical.mode) {
            PerAppMode.Allow -> addAllowed
            PerAppMode.Exclude -> addDisallowed
            PerAppMode.All -> return VpnFilterOutcome(PerAppMode.All, emptyList(), emptyList())
        }
        for (pkg in canonical.packages) {
            if (installer(pkg)) applied.add(pkg) else missing.add(pkg)
        }
        if (canonical.mode == PerAppMode.Allow && applied.isEmpty()) {
            throw IllegalStateException("None of the selected allowed apps are installed")
        }
        return VpnFilterOutcome(canonical.mode, applied, missing)
    }
}
