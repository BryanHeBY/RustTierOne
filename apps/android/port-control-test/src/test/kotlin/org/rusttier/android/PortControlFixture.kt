@file:Suppress("UNUSED_PARAMETER")

package org.rusttier.android

import android.net.Network
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CompletableDeferred

internal const val NETWORK = 0x0123456789abcdefL
internal const val FIRST = "10.244.4.10"
internal const val SECOND = "10.244.4.11"

/** The signed offer is a precondition of this control test. No VPN or JNI is started. */
internal class HostedRouteOffer {
    val key = HostedRouteKey(1, 1, 1)
    val advertisedAddresses = listOf("$FIRST/16", "$SECOND/16")
    val plan = checkNotNull(HostedRoutePlan.parse(1500, advertisedAddresses, listOf("10.244.0.0/16"), false))
    val signedNetworks = listOf(SignedNetwork(NETWORK.toULong(), 23uL, advertisedAddresses))

    class SignedNetwork(val network: ULong, val revision: ULong, val assigned: List<String>)
}

internal object RustTierServiceForwardingNative {
    fun hasNetworkRules() = true
}

internal class RustTierHostedSession : HostedServiceForwardingSession {
    private val proposal = HostedRouteOffer()
    @Volatile var allowSecond = true
    @Volatile var installedVpn = Network()
    @Volatile var installedInterface = ""
    fun routeProposal(): HostedRouteOffer? = proposal

    fun networkPortScope(
        offer: HostedRouteOffer,
        installation: HostedServiceForwardingInstallation,
        valid: () -> Boolean,
        matchesVpn: (Network, String) -> Boolean,
    ): HostedServiceScope =
        if (offer === proposal && valid() && matchesVpn(installedVpn, installedInterface) &&
            (allowSecond || installation.entrance.hostAddress != SECOND))
            HostedServiceScope.Current
        else HostedServiceScope.Unverified

    override fun openServiceForwarding(
        installation: HostedServiceForwardingInstallation,
        current: () -> HostedServiceForwardingInstallation?,
        enabled: () -> Boolean,
    ): HostedServiceForwardingOpen = error("No cooperating service in control tests")
}

internal class HostedPortRelay private constructor(val entrance: Inet4Address) {
    fun close() {}

    companion object {
        fun prepare(
            local: Inet4Address,
            entrance: Inet4Address,
            tunnelIndex: Int,
            loopbackIndex: Int,
            localSources: Set<InetAddress>,
            sources: PortSourceSubnets,
            rules: List<PortMappingDraft>,
            current: () -> Boolean,
            connectTcp: (Socket, InetSocketAddress) -> Boolean,
            connectUdp: (DatagramSocket, InetSocketAddress) -> Boolean,
        ): HostedPortRelay? {
            check(tunnelIndex != loopbackIndex && current() && entrance in localSources)
            check(rules.map { it.transport } == listOf(MappedTransport.TCP, MappedTransport.UDP))
            return HostedPortRelay(entrance)
        }
    }
}

/** Native withdrawal and actor release are independently controlled by the test. */
internal class TestActor : HostedPortActor {
    @Volatile var beforeRegistration: () -> Unit = {}
    val events = CopyOnWriteArrayList<String>()
    val reserved = AtomicBoolean(false)
    val releaseAllowed = AtomicBoolean(false)
    val withdrawn = AtomicBoolean(false)
    val withdrawalObserved = CompletableDeferred<Unit>()

    override fun currentThread(): Thread? = null
    override fun reserve(
        open: () -> HostedServiceForwardingLane?,
        skip: () -> Boolean,
        fence: () -> Unit,
        replyScope: HostedPortReplyScope,
    ): HostedPortActor.Reservation? = error("The test lane owns the reservation")
}

/** Only the lane side of the SDK boundary is simulated. The production control
 * polls these receipts on its own worker and verifies the request generations. */
internal class HostedPortSdkLane private constructor(
    private val actor: TestActor,
    installation: HostedServiceForwardingInstallation,
    private val current: () -> Boolean,
    private val confirmScope: () -> Boolean,
) {
    private val sequence = installation.installationGeneration
    private val request = HostedServiceForwardingRequest(
        HostedServiceForwardingOwnerId(), sequence, installation.configurationGeneration,
        installation.authorizationGeneration, listOf(1L, 2L),
    )
    private val retiring = AtomicBoolean(false)
    private var released = false
    private var activated = false

    fun retire() {
        if (retiring.compareAndSet(false, true)) actor.events.add("fenced-$sequence")
    }

    fun activate(): Boolean {
        if (!current()) return false
        if (!activated) actor.events.add("applied-$sequence")
        activated = true
        return true
    }

    fun isSettled() = released

    fun readReceipt(): HostedServiceForwardingReceipt {
        if (!activated && !retiring.get()) {
            actor.beforeRegistration()
            if (!confirmScope()) {
                check(actor.reserved.compareAndSet(true, false))
                released = true
                actor.events.add("rejected-$sequence")
                return HostedServiceForwardingReceipt(
                    request, HostedServiceApplicationState.Disabled, HostedServiceCleanupState.NotInstalled,
                )
            }
        }
        if (!retiring.get()) return HostedServiceForwardingReceipt(
            request, HostedServiceApplicationState.Applied, HostedServiceCleanupState.None,
        )
        if (!actor.withdrawn.get()) return HostedServiceForwardingReceipt(
            request, HostedServiceApplicationState.Disabled, HostedServiceCleanupState.Pending,
        )
        if (!released && actor.releaseAllowed.get()) {
            check(actor.reserved.compareAndSet(true, false))
            released = true
            actor.events.add("released-$sequence")
        }
        actor.withdrawalObserved.complete(Unit)
        return HostedServiceForwardingReceipt(
            request, HostedServiceApplicationState.Disabled, HostedServiceCleanupState.Withdrawn,
        )
    }

    companion object {
        fun prepare(
            actor: HostedPortActor,
            session: RustTierHostedSession,
            route: HostedRouteOffer,
            installation: HostedServiceForwardingInstallation,
            current: () -> Boolean,
            relay: HostedPortRelay,
            sources: PortSourceSubnets,
            confirmScope: () -> Boolean,
        ): HostedPortSdkLane? {
            actor as TestActor
            check(installation.entrance == relay.entrance)
            actor.events.add("prepare-${installation.installationGeneration}-${relay.entrance.hostAddress}")
            check(actor.reserved.compareAndSet(false, true)) { "Overlapping reservations" }
            return HostedPortSdkLane(actor, installation, current, confirmScope)
        }
    }
}
