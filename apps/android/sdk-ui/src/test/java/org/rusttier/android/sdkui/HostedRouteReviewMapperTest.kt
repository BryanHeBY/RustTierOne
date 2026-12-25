package org.rusttier.android.sdkui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.rusttier.android.RustTierAndroidRoutePlanner

class HostedRouteReviewMapperTest {
    @Test
    fun mapsPlannedAndConflictResults() {
        val planned = RustTierAndroidRoutePlanner.plan(
            assignedAddresses = listOf("10.244.4.10/16"),
            admittedRoutes = listOf("10.244.0.0/16", "10.10.4.0/24"),
            physicalPreferredRoutes = listOf("10.10.4.0/24"),
            physicalAddresses = listOf("192.168.1.5/24"),
        )
        val review = HostedRouteReviewMapper.fromPlan(
            networkId = "aabbccddee001122",
            result = planned,
            networkName = "Office",
            revision = 4L,
            managedViaByDestination = mapOf("10.10.4.0/24" to "10.244.4.1"),
        )
        assertTrue(review.canConfirm)
        assertEquals("Office", review.networkName)
        assertEquals(4L, review.revision)
        assertEquals(listOf("10.244.4.10/16"), review.addresses)
        assertEquals("10.244.4.1", review.routes.first { it.offeredPrefix == "10.10.4.0/24" }.via)
        assertEquals(listOf("10.10.4.0/24"), review.routes.first { it.offeredPrefix == "10.10.4.0/24" }.physicalOverrides)

        val conflict = RustTierAndroidRoutePlanner.plan(
            assignedAddresses = listOf("192.168.1.5/24"),
            admittedRoutes = listOf("192.168.1.0/24"),
            physicalPreferredRoutes = listOf("192.168.1.0/24"),
            physicalAddresses = listOf("192.168.1.5/24"),
        )
        val conflictReview = HostedRouteReviewMapper.fromPlan("aabbccddee001122", conflict)
        assertFalse(conflictReview.canConfirm)
        assertTrue(conflictReview.conflicts.isNotEmpty())
    }

    @Test
    fun usesCustomLocalizedConflictReasons() {
        val conflict = RustTierAndroidRoutePlanner.plan(
            assignedAddresses = listOf("192.168.1.5/24"),
            admittedRoutes = listOf("192.168.1.0/24"),
            physicalPreferredRoutes = listOf("192.168.1.0/24"),
            physicalAddresses = listOf("192.168.1.5/24"),
        )
        val customStrings = object : HostedUiStrings by HostedUiStrings.English {
            override fun routeConflictReason(reason: RustTierAndroidRoutePlanner.ConflictReason): String =
                "CONFLICT:${reason.name}"
        }
        val review = HostedRouteReviewMapper.fromPlan(
            networkId = "aabbccddee001122",
            result = conflict,
            strings = customStrings,
        )
        assertTrue(review.conflicts.single().endsWith("CONFLICT:DuplicatePhysicalAddress"))
    }
}
