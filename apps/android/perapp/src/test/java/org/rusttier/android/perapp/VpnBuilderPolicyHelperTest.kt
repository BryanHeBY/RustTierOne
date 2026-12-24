package org.rusttier.android.perapp

import org.junit.Assert.assertEquals
import org.junit.Test

class VpnBuilderPolicyHelperTest {
    @Test
    fun appliesAllowAndExcludeSkippingMissingPackages() {
        val allowed = mutableListOf<String>()
        val allowOutcome = VpnBuilderPolicyHelper.apply(
            policy = PerAppPolicy(PerAppMode.Allow, setOf("com.ok", "com.missing")),
            addAllowed = { pkg ->
                if (pkg == "com.ok") {
                    allowed.add(pkg)
                    true
                } else {
                    false
                }
            },
            addDisallowed = { error("unexpected exclude") },
        )
        assertEquals(PerAppMode.Allow, allowOutcome.mode)
        assertEquals(listOf("com.ok"), allowOutcome.appliedPackages)
        assertEquals(listOf("com.missing"), allowOutcome.missingPackages)
        assertEquals(listOf("com.ok"), allowed)

        val excluded = mutableListOf<String>()
        val excludeOutcome = VpnBuilderPolicyHelper.apply(
            policy = PerAppPolicy(PerAppMode.Exclude, setOf("com.skip", "com.gone")),
            addAllowed = { error("unexpected allow") },
            addDisallowed = { pkg ->
                if (pkg == "com.skip") {
                    excluded.add(pkg)
                    true
                } else {
                    false
                }
            },
        )
        assertEquals(PerAppMode.Exclude, excludeOutcome.mode)
        assertEquals(listOf("com.skip"), excludeOutcome.appliedPackages)
        assertEquals(listOf("com.gone"), excludeOutcome.missingPackages)
        assertEquals(listOf("com.skip"), excluded)
    }

    @Test(expected = IllegalStateException::class)
    fun emptyInstalledAllowlistFailsClosed() {
        VpnBuilderPolicyHelper.apply(
            policy = PerAppPolicy(PerAppMode.Allow, setOf("com.missing")),
            addAllowed = { false },
            addDisallowed = { false },
        )
    }
}
