package org.rusttier.android

import android.os.ParcelFileDescriptor
import java.io.Closeable
import java.net.Inet4Address
import java.util.IdentityHashMap

/** Obtain this view from the existing hosted session. This API never starts a session or VPN. */
interface HostedServiceForwardingSession {
    fun openServiceForwarding(
        installation: HostedServiceForwardingInstallation,
        current: () -> HostedServiceForwardingInstallation?,
        enabled: () -> Boolean = { false },
    ): HostedServiceForwardingOpen

    companion object {
        /** The owning transport passes its existing session object. No raw JNI handle is accepted. */
        @JvmStatic
        fun fromHostedSession(session: Any): HostedServiceForwardingSession? = session as? RustTierHostedSession
    }
}

/** The host publishes this immutable object after transport ACK and replaces it on any generation change. */
class HostedServiceForwardingInstallation(
    val installationGeneration: Long,
    val configurationGeneration: Long,
    val authorizationGeneration: Long,
    val signedNetwork: Long,
    val tunFd: Int,
    val entrance: Inet4Address,
    val local: Inet4Address,
    val prefixLength: Int,
)

sealed interface HostedServiceForwardingOpen {
    class Ready internal constructor(val host: HostedServiceForwardingHost) : HostedServiceForwardingOpen
    data object Disabled : HostedServiceForwardingOpen
    data object SdkUnavailable : HostedServiceForwardingOpen
    data object InstallationUnverified : HostedServiceForwardingOpen
    data object PreviousPending : HostedServiceForwardingOpen
}

/** Explicit loan by one cooperating, host-verified service. The caller retains FD ownership. */
class HostedServiceForwardingBinding(
    val protocol: HostedServiceProtocol,
    val port: Int,
    val borrowed: ParcelFileDescriptor,
)

/** A stable, in-process service identity. The host issues it only after local component verification. */
class HostedServiceForwardingService internal constructor()

class HostedServiceForwardingGrant internal constructor(
    internal val registration: HostedServiceRegistrationRegistry.Registration,
)

sealed interface HostedServiceForwardingRegistration {
    class Authorized internal constructor(val grant: HostedServiceForwardingGrant) : HostedServiceForwardingRegistration
    data object Stale : HostedServiceForwardingRegistration
    data object InstallationUnverified : HostedServiceForwardingRegistration
    data object BindingOrPeerUnconfirmed : HostedServiceForwardingRegistration
}

/**
 * Control path of the already installed owner. Do not expose it over IPC. The host authenticates the
 * cooperating component and owns the loan; the SDK independently validates current peer and kernel
 * binding. Revoke before returning the loan. Drain or skip the actor lane, then poll its receipt.
 */
class HostedServiceForwardingHost internal constructor(
    private val owner: HostedServiceForwardingOwner<ParcelFileDescriptor>,
    private val authority: Any,
) : Closeable {
    private class Entry(val slot: HostedServiceRegistrationRegistry.Service) {
        var revision: Long = 0
        var grant: HostedServiceForwardingGrant? = null
        var bindings: Set<HostedServicePortEvidence.Binding<ParcelFileDescriptor>> = emptySet()
    }

    private val services = IdentityHashMap<HostedServiceForwardingService, Entry>()
    private var closed = false

    @Synchronized
    fun declareVerifiedService(): HostedServiceForwardingService? {
        if (closed || !owner.isCurrent() || services.size >= 128) return null
        val service = HostedServiceForwardingService()
        val slot = owner.registry.declare(authority, service, service) ?: return null
        services[service] = Entry(slot)
        return service
    }

    @Synchronized
    fun offer(
        service: HostedServiceForwardingService,
        revision: Long,
        rules: List<HostedServiceRule>,
        bindings: List<HostedServiceForwardingBinding>,
    ): HostedServiceForwardingRegistration {
        if (closed || !owner.isCurrent()) return HostedServiceForwardingRegistration.InstallationUnverified
        val entry = services[service]?.takeIf { revision > it.revision } ?: return HostedServiceForwardingRegistration.Stale
        entry.revision = revision
        forget(service, entry)
        val lent = linkedSetOf<HostedServicePortEvidence.Binding<ParcelFileDescriptor>>()
        fun deny(): HostedServiceForwardingRegistration {
            lent.forEach(owner.evidence::retireBinding)
            owner.registry.revoke(authority, entry.slot, revision)
            return HostedServiceForwardingRegistration.BindingOrPeerUnconfirmed
        }
        if (bindings.isEmpty() || bindings.size > 128 || rules.isEmpty() || rules.size > 32) return deny()
        for (binding in bindings) {
            val exact = owner.evidence.observeExclusiveBinding(binding.protocol, binding.port, binding.borrowed) ?: return deny()
            lent.add(exact)
        }
        val observed = runCatching { owner.evidence.readRules(true, rules) }.getOrNull() ?: return deny()
        if (!owner.registry.authorize(authority, entry.slot, revision, observed, lent)) return deny()
        val registration = owner.registry.register(service, entry.slot, revision) ?: return deny()
        val grant = HostedServiceForwardingGrant(registration)
        entry.bindings = lent
        entry.grant = grant
        return HostedServiceForwardingRegistration.Authorized(grant)
    }

    @Synchronized
    fun prepare(actor: Thread, grants: List<HostedServiceForwardingGrant>): HostedServiceForwardingAdapter? =
        if (closed) null else owner.prepare(actor, grants.map { it.registration })

    @Synchronized
    fun revoke(service: HostedServiceForwardingService, revision: Long): Boolean {
        if (closed) return false
        val entry = services[service]?.takeIf { revision > it.revision } ?: return false
        entry.revision = revision
        forget(service, entry)
        return owner.registry.revoke(authority, entry.slot, revision)
    }

    @Synchronized
    override fun close() {
        if (closed) return
        closed = true
        owner.retire()
        owner.evidence.close()
        services.clear()
    }

    internal fun replacementAllowed(): Boolean = owner.retirementComplete()

    private fun forget(service: HostedServiceForwardingService, entry: Entry) {
        owner.fenceActiveLane()
        entry.grant?.let { owner.registry.withdraw(service, it.registration) }
        entry.bindings.forEach(owner.evidence::retireBinding)
        entry.grant = null
        entry.bindings = emptySet()
    }
}
