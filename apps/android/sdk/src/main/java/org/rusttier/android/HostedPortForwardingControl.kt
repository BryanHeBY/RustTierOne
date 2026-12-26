package org.rusttier.android

import android.net.Network
import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/** One manual mapping set tied to the current hosted installation. */
class HostedPortForwardingControl(
    private val store: RustTierPortDraftStore,
    private val actor: HostedPortActor,
    private val current: () -> Transport?,
) {
    /** The host supplies the existing VPN and its transport. The SDK rechecks the current signed offer. */
    class Transport private constructor(
        internal val session: RustTierHostedSession,
        internal val offer: HostedRouteOffer,
        internal val descriptor: ParcelFileDescriptor,
        internal val local: Inet4Address,
        internal val prefix: Int,
        internal val network: ULong,
        internal val tunNetwork: Network,
        internal val interfaceName: String,
        internal val underlay: Network,
        internal val underlayAddresses: List<InetAddress>,
        internal val service: VpnService,
        internal val underlayCurrent: () -> Boolean,
    ) {
        companion object {
            fun fromInstalledVpn(
                hostedSession: Any,
                routeToken: Long,
                descriptor: ParcelFileDescriptor,
                local: Inet4Address,
                prefix: Int,
                signedNetwork: Long,
                tunNetwork: Network,
                interfaceName: String,
                underlay: Network,
                underlayAddresses: List<InetAddress>,
                service: VpnService,
                underlayCurrent: () -> Boolean,
            ): Transport? {
                val session = hostedSession as? RustTierHostedSession ?: return null
                val network = signedNetwork.toULong()
                val offer = session.routeProposal()?.takeIf { it.key.token == routeToken } ?: return null
                if (network == 0uL || prefix !in 1..32 || interfaceName.isBlank() ||
                    offer.signedNetworks.singleOrNull()?.network != network
                ) return null
                return Transport(session, offer, descriptor, local, prefix, network, tunNetwork, interfaceName,
                    underlay, underlayAddresses.toList(), service, underlayCurrent)
            }
        }
    }

    class Selection private constructor(
        internal val configuration: Long,
        internal val entrance: String?,
    ) {
        companion object {
            fun create(configuration: Long, entrance: String? = null): Selection? {
                if (configuration <= 0 || (entrance != null && ipv4(entrance) == null)) return null
                return Selection(configuration, entrance)
            }
        }
    }

    private class Attempt(val transport: Transport, val installation: HostedServiceForwardingInstallation) {
        val lifecycle = HostedPortAttemptState(installation.authorizationGeneration)
        val lane = AtomicReference<HostedPortSdkLane?>()
        val preference = AtomicReference<HostedPortPreferenceAuthority.Permit?>()
    }

    private val attempt = AtomicReference<Attempt?>()
    private val revision = AtomicLong()
    private val resumeGate = HostedPortResumeGate()
    private val persistentStarts = Any()
    private val worker = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /**
     * Persist an explicit On only after validating the active RT transport and the
     * exact draft generation. A successful command still awaits the apply receipt.
     */
    suspend fun enablePersistent(
        sequence: Long,
        selected: Selection,
        preferences: HostedPortPreferenceStore,
        expectedRevision: Long,
        confirmedTransport: Transport? = null,
    ): String? {
        if (sequence <= 0) return "stale_owner"
        // Callers that checked installation on another dispatcher can supply the
        // exact Transport they saw instead of adopting the replacement reader.
        val installed = current()?.takeIf { confirmedTransport == null || it === confirmedTransport }
            ?: return "stale_owner"
        val stamp = persistentAuthority.stamp()
        return withContext(Dispatchers.IO) {
            synchronized(persistentStarts) {
                if (persistentAuthority.stamp() !== stamp) return@synchronized "superseded"
                runStart(sequence, selected, installed) { transport, drafts, valid ->
                    persistentAuthority.enable(
                        stamp, preferences, expectedRevision, transport.network.toLong(),
                        drafts.generation, selected.entrance,
                    ) { preferenceContextIssue(drafts, valid) }
                }
            }
        }
    }

    /**
     * Schedule a single background resume decision for a confirmed installation.
     * The host may call from the packet actor; the enqueue path performs no I/O.
     */
    fun resumePersistent(
        sequence: Long,
        installed: Transport,
        preferences: HostedPortPreferenceStore,
        completed: (String?) -> Unit = {},
    ): Boolean {
        val stamp = persistentAuthority.stamp()
        if (!resumeGate.claim(sequence, current() === installed)) return false
        worker.launch {
            val result = synchronized(persistentStarts) {
                if (persistentAuthority.stamp() !== stamp) return@synchronized "superseded"
                if (current() !== installed) return@synchronized "stale_owner"
                val snapshot = preferences.load()
                snapshot.issue?.let { return@synchronized HostedPortPreferenceAuthority.issue(it) }
                val desired = snapshot.desired ?: return@synchronized null
                if (desired.network != installed.network.toLong()) return@synchronized "stale_owner"
                val selected = Selection.create(desired.configurationGeneration, desired.entrance)
                    ?: return@synchronized "invalid_selection"
                runStart(sequence, selected, installed) { _, drafts, valid ->
                    persistentAuthority.resume(stamp, preferences, snapshot) {
                        preferenceContextIssue(drafts, valid)
                    }
                }
            }
            completed(result)
        }
        return true
    }

    private fun preferenceContextIssue(drafts: PortDraftSnapshot, valid: () -> Boolean): String? {
        if (!valid()) return "superseded"
        val configured = runCatching { store.load() }.getOrNull() ?: return "configuration_unreadable"
        if (configured != drafts) return "configuration_changed"
        return if (valid()) null else "superseded"
    }

    fun start(sequence: Long, selected: Selection): String? = runStart(sequence, selected)

    private fun runStart(
        sequence: Long,
        selected: Selection,
        expectedTransport: Transport? = null,
        persistAfterVerification: ((Transport, PortDraftSnapshot, () -> Boolean) -> HostedPortPreferenceAuthority.Grant)? = null,
    ): String? {
        val previous = attempt.get()
        if (previous != null && !previous.lifecycle.settled) return "request_pending"
        val operation = revision.incrementAndGet()
        val transport = current()?.takeIf { expectedTransport == null || it === expectedTransport }
            ?: return "stale_owner"
        if (!runCatching(RustTierServiceForwardingNative::hasNetworkRules).getOrDefault(false))
            return "source_subnets_unavailable"
        val signed = transport.offer.signedNetworks.singleOrNull()?.takeIf {
            it.network == transport.network && it.revision > 0uL &&
                it.assigned.isNotEmpty() && it.assigned.toSet() == transport.offer.advertisedAddresses.toSet()
        } ?: return "stale_owner"
        val addresses = signed.assigned.map { it.substringBefore('/') }
        if (addresses.size != addresses.toSet().size) return "stale_owner"
        val entrance = (selected.entrance?.takeIf(addresses::contains)
            ?: addresses.singleOrNull()?.takeIf { selected.entrance == null })?.let(::ipv4)
            ?: return "select_signed_address"
        val saved = runCatching { store.load() }.getOrNull() ?: return "configuration_unreadable"
        if (saved.generation != selected.configuration) return "configuration_changed"
        val activeDrafts = saved.rules.filter(PortMappingDraft::enabled).flatMap(PortMappingDraft::expandTransports)
        if (activeDrafts.isEmpty() || activeDrafts.size > PortMappingDraft.MAX_RULES ||
            activeDrafts.sumOf { it.entry.last - it.entry.first + 1 } > PortMappingDraft.MAX_TOTAL_PORTS
        ) return "invalid_rules"
        if (!store.permits(activeDrafts)) return "target_disallowed"
        if (activeDrafts.any { it.targetAddress == null }) return "enter_target_address"
        if (activeDrafts.any { draft ->
                draft.targetAddress == entrance.hostAddress && activeDrafts.any { other ->
                    draft.transport == other.transport && draft.service.first <= other.entry.last && other.entry.first <= draft.service.last
                }
            }) return "mapping_targets_own_entry"

        val authorization = signed.revision.toLong().takeIf { it > 0 } ?: return "stale_owner"
        val fd = runCatching { transport.descriptor.fd }.getOrNull() ?: return "stale_owner"
        val next = Attempt(transport, HostedServiceForwardingInstallation(
            sequence, saved.generation, authorization, transport.network.toLong(), fd, entrance, transport.local, transport.prefix,
        ))
        if (revision.get() != operation || !attempt.compareAndSet(previous, next)) return "superseded"
        // Check the same scoped intent at preparation, actor entry and the final relay write.
        fun valid() = revision.get() == operation && attempt.get() === next && next.lifecycle.enabled &&
            current() === transport && next.preference.get()?.current() != false && store.permits(activeDrafts)
        fun fail(issue: String): String {
            next.lifecycle.preparationFailed(issue)
            return issue
        }
        if (!valid()) return fail("superseded")

        // No listeners are opened until the current RT and actual installed TUN are confirmed.
        when (runCatching {
            transport.session.networkPortScope(transport.offer, next.installation, ::valid)
        }.getOrNull()) {
            HostedServiceScope.Current -> Unit
            else -> return fail("binding_unconfirmed")
        }

        if (persistAfterVerification != null) {
            when (val result = persistAfterVerification(transport, saved, ::valid)) {
                is HostedPortPreferenceAuthority.Grant.Rejected -> return fail(result.issue)
                is HostedPortPreferenceAuthority.Grant.Accepted -> next.preference.set(result.permit)
            }
            preferenceContextIssue(saved, ::valid)?.let { return fail(it) }
        }

        val tunnel = runCatching { NetworkInterface.getByName(transport.interfaceName) }.getOrNull()
            ?: return fail("binding_unconfirmed")
        val loopback = runCatching { NetworkInterface.getByName("lo")?.takeIf { it.isLoopback } }.getOrNull()
            ?: return fail("binding_unconfirmed")
        if (tunnel.index == loopback.index || !valid()) return fail("binding_unconfirmed")
        val relay = HostedPortRelay.prepare(
            transport.local, entrance, tunnel.index, loopback.index, localPortSources(transport, entrance),
            saved.sources, activeDrafts, ::valid,
            { socket, target -> connectMappedTarget(transport, socket, target) },
            { socket, target -> connectMappedTarget(transport, socket, target) },
        ) ?: return fail("binding_unconfirmed")
        if (persistAfterVerification != null) {
            preferenceContextIssue(saved, ::valid)?.let {
                relay.close()
                return fail(it)
            }
        }
        val lane = runCatching {
            HostedPortSdkLane.prepare(actor, transport.session, transport.offer, next.installation,
                ::valid, relay, saved.sources)
        }.getOrNull() ?: return fail("binding_unconfirmed")
        next.lane.set(lane)
        // A stop that arrived before reservation publication must still fence this lane.
        if (!valid()) {
            next.lifecycle.stop("configuration_or_owner_changed")
            lane.retire()
        }
        worker.launch { observe(next, lane, activeDrafts) }
        return null
    }

    fun stop() {
        revision.incrementAndGet()
        attempt.get()?.let { retire(it, null) }
    }

    /** A timeout leaves withdrawal pending. Call again to wait on the same
     * attempt. Only a matching native cleanup and reservation settlement count. */
    suspend fun awaitRetirement(timeoutMs: Long): Boolean {
        val retiring = attempt.get() ?: return true
        if (retiring.lifecycle.settled) return true
        if (retiring.lifecycle.enabled || timeoutMs <= 0) return false
        return withTimeoutOrNull(timeoutMs) {
            while (!retiring.lifecycle.settled) delay(25)
            true
        } ?: false
    }

    private fun retire(value: Attempt, issue: String?) {
        if (value.lifecycle.stop(issue)) value.lane.get()?.retire()
    }

    private suspend fun observe(value: Attempt, lane: HostedPortSdkLane, rules: List<PortMappingDraft>) {
        val sdk = value.installation
        while (attempt.get() === value) {
            if (!store.permits(rules)) retire(value, "target_disallowed")
            if (value.lifecycle.enabled && (current() !== value.transport ||
                    value.preference.get()?.stillDesired() == false ||
                    runCatching { store.load().generation }.getOrNull() != sdk.configurationGeneration
                )) retire(value, "configuration_or_owner_changed")
            val receipt = runCatching(lane::readReceipt).getOrElse {
                retire(value, "binding_unconfirmed")
                null
            }
            val request = receipt?.request
            if (receipt != null && request != null && request.installationGeneration == sdk.installationGeneration &&
                request.configurationGeneration == sdk.configurationGeneration && request.authorizationGeneration == sdk.authorizationGeneration
            ) {
                // Native installation alone does not mean the SDK relay has opened its local entry.
                if (receipt.application == HostedServiceApplicationState.Applied &&
                    receipt.cleanup == HostedServiceCleanupState.None && value.lifecycle.enabled &&
                    !runCatching(lane::activate).getOrDefault(false)
                ) retire(value, "local_entry_unavailable")
                value.lifecycle.observe(receipt, lane.isSettled())
                if (value.lifecycle.settled) {
                    value.lane.set(null)
                    return
                }
                if (!value.lifecycle.enabled) lane.retire()
            }
            delay(250)
        }
    }

    fun readback(installation: Long, configuration: Long): HostedPortControlReadback {
        val reading = attempt.get()?.takeIf {
            it.installation.installationGeneration == installation &&
                it.installation.configurationGeneration == configuration
        } ?: return HostedPortControlReadback()
        val observed = reading.lifecycle.observation()
        if (attempt.get() !== reading) return HostedPortControlReadback()
        if (current() !== reading.transport && !reading.lifecycle.settled) {
            return observed.copy(state = HostedPortControlState.WithdrawalPending, issue = "stale_owner")
        }
        // Off can close a preference permit before the actor acknowledges cleanup.
        if (reading.preference.get()?.current() == false &&
            observed.state != HostedPortControlState.Disabled && observed.state != HostedPortControlState.Withdrawn
        ) return observed.copy(state = HostedPortControlState.WithdrawalPending)
        return observed
    }

    private fun localPortSources(transport: Transport, entrance: Inet4Address): Set<InetAddress> = buildSet {
        add(transport.local)
        add(entrance)
        add(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)))
        addAll(transport.underlayAddresses.filterIsInstance<Inet4Address>())
        addAll(transport.offer.advertisedAddresses.mapNotNull { ipv4(it.substringBefore('/')) })
    }

    /** Protect direct sockets and retain the installed RT path for verified RT destinations. */
    private fun mappedTargetPath(
        transport: Transport,
        address: InetAddress,
        protect: () -> Boolean,
        bind: (Network) -> Unit,
    ): Boolean {
        if (current() !== transport || !transport.underlayCurrent()) return false
        val local = address.isLoopbackAddress || address == transport.local || address in transport.underlayAddresses ||
            transport.offer.advertisedAddresses.any { PortMappingDraft.parseTarget(it.substringBefore('/')) == address }
        if (!local && transport.offer.plan.routes.any { it.contains(address) }) {
            bind(transport.tunNetwork)
        } else {
            if (transport.service.isLockdownEnabled || !protect()) return false
            if (!local) bind(transport.underlay)
        }
        return current() === transport && transport.underlayCurrent()
    }

    private fun connectMappedTarget(transport: Transport, socket: Socket, target: InetSocketAddress): Boolean {
        // Android's plain Socket creates its file descriptor lazily. Set the option
        // before protect/bind so the relay can deliver short interactive writes.
        socket.tcpNoDelay = true
        return mappedTargetPath(transport, target.address, { transport.service.protect(socket) }, { it.bindSocket(socket) }) &&
            run { socket.connect(target, 5_000); current() === transport }
    }

    private fun connectMappedTarget(transport: Transport, socket: DatagramSocket, target: InetSocketAddress): Boolean =
        mappedTargetPath(transport, target.address, { transport.service.protect(socket) }, { it.bindSocket(socket) }) &&
            run { socket.connect(target); current() === transport }

    companion object {
        private val persistentAuthority = HostedPortPreferenceAuthority()

        /** An accepted Off fences first, even when there is no currently installed owner. */
        suspend fun disablePersistent(
            preferences: HostedPortPreferenceStore,
            expectedRevision: Long,
            controller: HostedPortForwardingControl? = null,
        ): String? = withContext(NonCancellable + Dispatchers.IO) {
            persistentAuthority.disable(preferences, expectedRevision) { controller?.stop() }
        }

        private fun ipv4(value: String): Inet4Address? = PortMappingDraft.parseTarget(value) as? Inet4Address
    }
}


/** Serializes preference changes while leaving the packet actor a lock-free local fence. */
internal class HostedPortPreferenceAuthority {
    private val activeStamp = AtomicReference(Any())
    private var lastGranted: HostedPortPreferenceStore.Snapshot? = null
    private var resumeBlocked = false

    class Permit internal constructor(
        private val authority: HostedPortPreferenceAuthority,
        private val stamp: Any,
        private val preferences: HostedPortPreferenceStore,
        private val snapshot: HostedPortPreferenceStore.Snapshot,
    ) {
        fun current(): Boolean = authority.activeStamp.get() === stamp
        fun stillDesired(): Boolean = current() && preferences.load() == snapshot && current()
    }

    sealed interface Grant {
        data class Accepted(val permit: Permit) : Grant
        data class Rejected(val issue: String) : Grant
    }

    fun stamp(): Any = activeStamp.get()

    @Synchronized
    fun enable(
        stamp: Any,
        preferences: HostedPortPreferenceStore,
        expectedRevision: Long,
        network: Long,
        configuration: Long,
        entrance: String?,
        contextIssue: () -> String?,
    ): Grant {
        if (activeStamp.get() !== stamp) return Grant.Rejected("superseded")
        val snapshot = preferences.load()
        snapshot.issue?.let { return Grant.Rejected(issue(it)) }
        if (snapshot.revision != expectedRevision) return Grant.Rejected("preference_changed")
        contextIssue()?.let { return Grant.Rejected(it) }
        return when (val result = preferences.enable(snapshot, network, configuration, entrance)) {
            is HostedPortPreferenceStore.WriteResult.Saved -> {
                resumeBlocked = false
                accepted(preferences, result.snapshot)
            }
            else -> Grant.Rejected(checkNotNull(writeIssue(result)))
        }
    }

    @Synchronized
    fun resume(
        stamp: Any,
        preferences: HostedPortPreferenceStore,
        expected: HostedPortPreferenceStore.Snapshot,
        contextIssue: () -> String?,
    ): Grant {
        if (activeStamp.get() !== stamp || resumeBlocked) return Grant.Rejected("superseded")
        val snapshot = preferences.load()
        snapshot.issue?.let { return Grant.Rejected(issue(it)) }
        if (snapshot != expected || snapshot.desired == null) return Grant.Rejected("preference_changed")
        contextIssue()?.let { return Grant.Rejected(it) }
        return accepted(preferences, snapshot)
    }

    @Synchronized
    fun disable(
        preferences: HostedPortPreferenceStore,
        expectedRevision: Long,
        fenceCurrent: () -> Unit,
    ): String? {
        val snapshot = preferences.load()
        // The last admitted revision still identifies an Off for that attempt
        // when storage cannot be read. Unrelated stale Off commands never fence it.
        val revision = if (snapshot.issue == null) snapshot.revision else lastGranted?.revision
        if (revision != expectedRevision) return snapshot.issue?.let(::issue) ?: "preference_changed"

        // Fence the old permission before changing the durable preference.
        // A failed write cannot silently resume this attempt in the same process.
        activeStamp.set(Any())
        resumeBlocked = true
        lastGranted = null
        fenceCurrent()
        snapshot.issue?.let { return issue(it) }
        return writeIssue(preferences.disable(snapshot))
    }

    private fun accepted(
        preferences: HostedPortPreferenceStore,
        snapshot: HostedPortPreferenceStore.Snapshot,
    ): Grant.Accepted {
        lastGranted = snapshot
        val stamp = Any()
        activeStamp.set(stamp)
        return Grant.Accepted(Permit(this, stamp, preferences, snapshot))
    }

    companion object {
        fun issue(issue: HostedPortPreferenceStore.Issue): String = when (issue) {
            HostedPortPreferenceStore.Issue.Corrupt -> "preference_corrupt"
            HostedPortPreferenceStore.Issue.Unavailable -> "preference_unavailable"
            HostedPortPreferenceStore.Issue.RevisionExhausted -> "preference_revision_exhausted"
        }
    }

    private fun writeIssue(result: HostedPortPreferenceStore.WriteResult): String? = when (result) {
        is HostedPortPreferenceStore.WriteResult.Saved -> null
        is HostedPortPreferenceStore.WriteResult.Changed -> "preference_changed"
        HostedPortPreferenceStore.WriteResult.InvalidSelection -> "invalid_selection"
        is HostedPortPreferenceStore.WriteResult.Failed -> issue(result.issue)
    }
}

internal class HostedPortResumeGate {
    private var latestInstallation = 0L

    @Synchronized
    fun claim(installation: Long, current: Boolean): Boolean {
        if (!current || installation <= latestInstallation) return false
        latestInstallation = installation
        return true
    }
}
