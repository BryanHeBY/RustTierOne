package org.rusttier.android

/** The exact already-owned nonblocking TUN, reported by its serialized packet actor. */
internal data class HostedServiceTun(val generation: Long, val fd: Int, val key: HostedRouteKey)

enum class HostedServiceProtocol(internal val ipProtocol: Int) { Tcp(6), Udp(17) }

data class HostedServiceRule(
    val id: Long,
    val member: Long,
    val protocol: HostedServiceProtocol,
    val first: Int,
    val last: Int = first,
    val targetFirst: Int = first,
)

enum class HostedServiceEvidenceState {
    Disabled, InvalidRule, EvidenceUnavailable, InstallationUnverified, DebugSafetyUnconfirmed, ChangedDuringRead,
    PeerUnverified, BindingUnknown, BindingMismatch, ReadyForAdmission,
}

data class HostedServicePortStatus(val targetPort: Int, val state: HostedServiceEvidenceState)

data class HostedServiceRuleStatus(
    val id: Long,
    val state: HostedServiceEvidenceState,
    val ports: List<HostedServicePortStatus> = emptyList(),
)

class HostedServiceEvidenceSnapshot internal constructor(
    val installationGeneration: Long,
    val rules: List<HostedServiceRuleStatus>,
    internal val owner: Any,
    internal val version: Any,
)

internal enum class HostedServiceScope { Current, Unavailable, Unverified, DebugSafetyUnconfirmed }

/**
 * Read-only observations bound to one SDK session and one TUN generation.
 * A status does not install rules or grant a packet lease. The caller must retire
 * this object before releasing/replacing the TUN and retire a binding before
 * closing/replacing the app-managed service descriptor.
 */
internal class HostedServicePortEvidence<Descriptor : Any>(
    private val installationGeneration: Long,
    private val inspectScope: () -> HostedServiceScope,
    private val verifiedPeer: (Long) -> Boolean,
    private val bound: (Descriptor, HostedServiceProtocol, Int) -> Boolean?,
) : AutoCloseable {
    internal class Binding<Descriptor : Any> internal constructor(
        internal val protocol: HostedServiceProtocol,
        internal val port: Int,
        internal val descriptor: Descriptor,
    )

    private val lock = Any()
    private val owner = Any()
    private val bindings = mutableMapOf<Pair<HostedServiceProtocol, Int>, Binding<Descriptor>>()
    private var revision = Any()
    private var retired = false
    private var latestRead: Any? = null
    private var witnessed: Pair<HostedServiceEvidenceSnapshot, List<HostedServiceRule>>? = null

    /** Register only a descriptor explicitly lent by its owning or cooperating service. */
    fun observeBinding(protocol: HostedServiceProtocol, port: Int, descriptor: Descriptor): Binding<Descriptor>? =
        observeBinding(protocol, port, descriptor, replace = true)

    fun observeExclusiveBinding(protocol: HostedServiceProtocol, port: Int, descriptor: Descriptor): Binding<Descriptor>? =
        observeBinding(protocol, port, descriptor, replace = false)

    private fun observeBinding(protocol: HostedServiceProtocol, port: Int, descriptor: Descriptor,
        replace: Boolean): Binding<Descriptor>? = synchronized(lock) {
            if (retired || !allowedPort(port)) return null
            val key = protocol to port
            if (key in bindings) {
                if (!replace) return null
            } else if (bindings.size >= 128) return null
            val binding = Binding(protocol, port, descriptor)
            bindings[key] = binding
            revision = Any()
            binding
        }

    /** A delayed removal from an old service instance cannot delete its replacement. */
    fun retireBinding(binding: Binding<Descriptor>): Boolean = synchronized(lock) {
        val key = binding.protocol to binding.port
        if (bindings[key] !== binding) return false
        bindings.remove(key)
        revision = Any()
        true
    }

    /** Invalidate any snapshot in flight when the owner observes a credential or rule change. */
    fun invalidate() = synchronized(lock) {
        revision = Any()
    }

    /** An actor should check this before displaying an asynchronously received snapshot. */
    fun isCurrent(snapshot: HostedServiceEvidenceSnapshot): Boolean = synchronized(lock) {
        !retired && snapshot.owner === owner && snapshot.version === revision
    }

    /** Private association: visible status rows cannot reconstruct a rule set or its provenance. */
    internal fun witnessedRules(snapshot: HostedServiceEvidenceSnapshot): List<HostedServiceRule>? = synchronized(lock) {
        witnessed?.takeIf { it.first === snapshot && isCurrent(snapshot) }?.second?.toList()
    }

    /** Borrow identities used by a complete, still-current read. Descriptors stay inside the SDK. */
    internal fun witnessedBindings(snapshot: HostedServiceEvidenceSnapshot): Set<Binding<Descriptor>>? = synchronized(lock) {
        val rules = witnessedRules(snapshot) ?: return null
        buildSet {
            for (rule in rules) {
                for (port in rule.targetFirst..rule.targetFirst + (rule.last - rule.first)) {
                    add(bindings[rule.protocol to port] ?: return null)
                }
            }
        }
    }

    /** Refresh on actor install, credential, rule or service events. No system-wide discovery. */
    fun readRules(enabled: Boolean, rules: List<HostedServiceRule>): HostedServiceEvidenceSnapshot {
        val selected = rules.toList()
        val read = Any()
        val (version, active) = synchronized(lock) {
            latestRead = read
            witnessed = null
            revision to bindings.toMap()
        }
        fun snapshot(rows: List<HostedServiceRuleStatus>) =
            HostedServiceEvidenceSnapshot(installationGeneration, rows, owner, version)
        fun result(state: HostedServiceEvidenceState) =
            snapshot(selected.map { HostedServiceRuleStatus(it.id, state) })
        if (!enabled) return result(HostedServiceEvidenceState.Disabled)
        if (!validRules(selected)) return result(HostedServiceEvidenceState.InvalidRule)
        if (synchronized(lock) { retired }) return result(HostedServiceEvidenceState.InstallationUnverified)

        fun current() = when (inspectScope()) {
            HostedServiceScope.Current -> null
            HostedServiceScope.Unavailable -> HostedServiceEvidenceState.EvidenceUnavailable
            HostedServiceScope.Unverified -> {
                close()
                HostedServiceEvidenceState.InstallationUnverified
            }
            HostedServiceScope.DebugSafetyUnconfirmed -> HostedServiceEvidenceState.DebugSafetyUnconfirmed
        }
        current()?.let { return result(it) }
        val peers = mutableMapOf<Long, Boolean>()
        val observed = selected.map { rule ->
            if (!peers.getOrPut(rule.member) { verifiedPeer(rule.member) }) {
                return@map HostedServiceRuleStatus(rule.id, HostedServiceEvidenceState.PeerUnverified)
            }
            val ports = (rule.targetFirst..rule.targetFirst + (rule.last - rule.first)).map { port ->
                val binding = active[rule.protocol to port]
                val outcome = binding?.let { bound(it.descriptor, rule.protocol, port) }
                HostedServicePortStatus(port, when (outcome) {
                    true -> HostedServiceEvidenceState.ReadyForAdmission
                    false -> HostedServiceEvidenceState.BindingMismatch
                    null -> HostedServiceEvidenceState.BindingUnknown
                })
            }
            val firstFailure = ports.firstOrNull { it.state != HostedServiceEvidenceState.ReadyForAdmission }
            HostedServiceRuleStatus(rule.id, firstFailure?.state ?: HostedServiceEvidenceState.ReadyForAdmission, ports)
        }
        val noLongerVerified = peers.filterValues { it }.keys.filterNot(verifiedPeer).toSet()
        val rows = selected.zip(observed).map { (rule, status) ->
            if (rule.member in noLongerVerified) HostedServiceRuleStatus(rule.id, HostedServiceEvidenceState.PeerUnverified)
            else status
        }
        current()?.let { return result(it) }
        return synchronized(lock) {
            when {
                retired -> result(HostedServiceEvidenceState.InstallationUnverified)
                revision !== version -> result(HostedServiceEvidenceState.ChangedDuringRead)
                else -> snapshot(rows).also {
                    if (latestRead === read && rows.isNotEmpty() && rows.all { row ->
                            row.state == HostedServiceEvidenceState.ReadyForAdmission
                        }
                    ) witnessed = it to selected
                }
            }
        }
    }

    override fun close() {
        synchronized(lock) {
            retired = true
            bindings.clear()
            witnessed = null
            revision = Any()
        }
    }

    private companion object {
        val guardedPorts = setOf(5037, 5554, 5555)
        fun allowedPort(port: Int): Boolean = port in 1..65535 && port !in guardedPorts

        fun validRules(rules: List<HostedServiceRule>): Boolean {
            if (rules.size > 32 || rules.map { it.id }.toSet().size != rules.size) return false
            val ingress = hashSetOf<Triple<Long, HostedServiceProtocol, Int>>()
            val target = hashSetOf<Triple<Long, HostedServiceProtocol, Int>>()
            var total = 0
            for (rule in rules) {
                if (rule.id <= 0 || rule.member !in 1..0xffffffffffL ||
                    !allowedPort(rule.first) || !allowedPort(rule.last) || !allowedPort(rule.targetFirst)
                ) return false
                val width = rule.last - rule.first
                if (width !in 0..31 || !allowedPort(rule.targetFirst + width)) return false
                total += width + 1
                if (total > 128) return false
                for (offset in 0..width) {
                    val from = rule.first + offset
                    val to = rule.targetFirst + offset
                    if (!allowedPort(from) || !allowedPort(to) ||
                        !ingress.add(Triple(rule.member, rule.protocol, from)) ||
                        !target.add(Triple(rule.member, rule.protocol, to))
                    ) return false
                }
            }
            return true
        }
    }
}
