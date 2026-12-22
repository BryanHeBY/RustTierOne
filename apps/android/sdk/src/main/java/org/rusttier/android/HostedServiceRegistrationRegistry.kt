package org.rusttier.android

import java.util.IdentityHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Register an explicitly cooperating service for one acknowledged installation.
 *
 * The host obtains the principal from its trusted local service integration. A package name,
 * a settings row, a peer credential or a descriptor supplied by an unverified caller cannot
 * issue a principal. Call on the host control path outside the packet actor's write lock.
 */
internal class HostedServiceRegistrationRegistry<Descriptor : Any>(
    private val installation: HostedServiceNativeInstall,
    private val current: () -> HostedServiceNativeInstall?,
    private val evidence: HostedServicePortEvidence<Descriptor>,
    private val authority: Any? = null,
    private val enabled: () -> Boolean = { false },
) {
    class Service internal constructor()
    class Registration internal constructor(internal val service: Service, val version: Long) {
        private val live = AtomicBoolean(true)
        internal fun liveForForwarding(): Boolean = live.get()
        private val forwardingFence = AtomicReference<(() -> Unit)?>(null)
        internal fun watchForwarding(fence: () -> Unit) {
            check(forwardingFence.compareAndSet(null, fence))
            if (!live.get() && forwardingFence.compareAndSet(fence, null)) fence()
        }
        internal fun unwatchForwarding(fence: () -> Unit) {
            forwardingFence.compareAndSet(fence, null)
        }
        internal fun fenceForwarding() {
            live.set(false)
            forwardingFence.getAndSet(null)?.invoke()
        }
    }

    /** Current input for the trusted installer. No apply, withdraw, or packet-write credential. */
    class Source<Descriptor : Any> internal constructor(
        val installationGeneration: Long,
        val version: Long,
        val bindings: Set<HostedServicePortEvidence.Binding<Descriptor>>,
        val rules: List<HostedServiceRule>,
    ) {
        val binding: HostedServicePortEvidence.Binding<Descriptor>? get() = bindings.singleOrNull()
    }

    private class Permission<Descriptor : Any>(
        val bindings: Set<HostedServicePortEvidence.Binding<Descriptor>>,
        val rules: List<HostedServiceRule>,
    )

    private class Entry<Descriptor : Any>(val principal: Any) {
        var version = 0L
        var permission: Permission<Descriptor>? = null
        var registration: Registration? = null

        fun invalidate() {
            registration?.fenceForwarding()
            permission = null
            registration = null
        }
    }

    private val services = mutableMapOf<Service, Entry<Descriptor>>()
    private val handles = IdentityHashMap<Any, Service>()
    private var retired = false

    /** Redeclaring the same trusted service preserves its version, including a revoke. */
    @Synchronized
    fun declare(source: Any, principal: Any, serviceIdentity: Any): Service? {
        if (source !== authority || !currentInstallation()) return null
        val known = handles[serviceIdentity]
        if (known != null) return known.takeIf { services[it]?.principal === principal }
        return Service().also {
            services[it] = Entry(principal)
            handles[serviceIdentity] = it
        }
    }

    /**
     * Replace the permission for this service with a newer revision. A rejected new revision
     * still invalidates the previous one. A late revision cannot change the service.
     */
    @Synchronized
    fun authorize(
        source: Any,
        service: Service,
        version: Long,
        observation: HostedServiceEvidenceSnapshot,
        binding: HostedServicePortEvidence.Binding<Descriptor>,
    ): Boolean = authorize(source, service, version, observation, setOf(binding))

    @Synchronized
    fun authorize(
        source: Any,
        service: Service,
        version: Long,
        observation: HostedServiceEvidenceSnapshot,
        bindings: Set<HostedServicePortEvidence.Binding<Descriptor>>,
    ): Boolean {
        val entry = advance(source, service, version) ?: return false
        val offered = bindings.toSet()
        if (offered.isEmpty()) return false
        val rules = evidence.witnessedRules(observation) ?: return false
        if (observation.installationGeneration != installation.tun.generation ||
            evidence.witnessedBindings(observation) != offered
        ) return false
        if (!currentInstallation() || entry.version != version || !evidence.isCurrent(observation) ||
            services.values.any { existing -> existing.permission?.bindings?.any { it in offered } == true }
        ) return false
        entry.permission = Permission(offered, rules)
        return true
    }

    /** A revoke carries a newer revision even when the register callback has not yet arrived. */
    @Synchronized
    fun revoke(source: Any, service: Service, version: Long): Boolean = advance(source, service, version) != null

    /** A local principal can accept only its own grant, using its exact version. */
    @Synchronized
    fun register(principal: Any, service: Service, version: Long): Registration? {
        val entry = services[service] ?: return null
        if (entry.principal !== principal || entry.version != version || livePermission(entry) == null ||
            entry.version != version
        ) return null
        return entry.registration ?: Registration(service, version).also { entry.registration = it }
    }

    /** A stale or foreign ticket cannot withdraw a replacement. The used version stays revoked. */
    @Synchronized
    fun withdraw(principal: Any, registration: Registration): Boolean {
        val entry = services[registration.service] ?: return false
        if (entry.principal !== principal || entry.registration !== registration) return false
        entry.invalidate()
        return true
    }

    /** Read one exact registration. The issuer can never enumerate foreign apps or listeners here. */
    @Synchronized
    fun read(source: Any, registration: Registration): Source<Descriptor>? {
        if (source !== authority) return null
        val entry = services[registration.service] ?: return null
        if (entry.registration !== registration) return null
        val permission = livePermission(entry) ?: return null
        if (entry.registration !== registration) return null
        return Source(installation.tun.generation, registration.version, permission.bindings.toSet(), permission.rules.toList())
    }

    @Synchronized
    fun retire(source: Any) {
        if (source === authority) discard()
    }

    private fun advance(source: Any, service: Service, version: Long): Entry<Descriptor>? {
        if (source !== authority || !currentInstallation()) return null
        val entry = services[service]?.takeIf { version > it.version } ?: return null
        entry.version = version
        entry.invalidate()
        return entry
    }

    private fun livePermission(entry: Entry<Descriptor>): Permission<Descriptor>? {
        if (!currentInstallation()) return null
        val permission = entry.permission ?: return null
        val verified = runCatching {
            val fresh = evidence.readRules(true, permission.rules)
            evidence.witnessedRules(fresh) == permission.rules &&
                evidence.witnessedBindings(fresh) == permission.bindings &&
                evidence.isCurrent(fresh)
        }.getOrDefault(false)
        if (!currentInstallation() || entry.permission !== permission) return null
        if (!verified) {
            entry.invalidate()
            return null
        }
        return permission
    }

    private fun currentInstallation(): Boolean {
        if (retired || authority == null) return false
        if (!runCatching { enabled() && installation.matches(current()) }.getOrDefault(false)) discard()
        return !retired
    }

    private fun discard() {
        retired = true
        services.values.forEach(Entry<Descriptor>::invalidate)
        services.clear()
        handles.clear()
    }
}
