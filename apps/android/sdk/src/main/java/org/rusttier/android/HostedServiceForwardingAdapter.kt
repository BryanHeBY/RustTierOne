package org.rusttier.android

import java.io.Closeable
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Public, versioned packet-actor contract. Instances are issued by the installed hosted owner. */
interface HostedServiceForwardingLane : Closeable {
    fun dispatch(): HostedServiceForwardingWrite
    fun reply(packet: ByteArray): HostedServiceForwardingReply
}

enum class HostedServiceForwardingWrite { Wrote, Empty, WaitWritable, Denied }
enum class HostedServiceForwardingReply { Unclaimed, Queued, QueueFull, Denied }

/** Opaque in-process owner identity. A numeric generation alone cannot identify an owner. */
class HostedServiceForwardingOwnerId internal constructor()

/** A single application attempt, with an identity suitable for matching delayed receipts. */
class HostedServiceForwardingRequest internal constructor(
    val owner: HostedServiceForwardingOwnerId,
    val installationGeneration: Long,
    val configurationGeneration: Long,
    val authorizationGeneration: Long,
    rules: List<Long>,
) {
    val ruleIds: List<Long> get() = rulesSnapshot.toList()
    private val rulesSnapshot = rules.toList()
}

enum class HostedServiceForwardingOpenFailure { DebugSafetyDenied }

class HostedServiceForwardingReceipt @JvmOverloads internal constructor(
    val request: HostedServiceForwardingRequest,
    val application: HostedServiceApplicationState,
    val cleanup: HostedServiceCleanupState,
    /** A known reason from this request's open attempt. Null leaves the cause unspecified. */
    val openFailure: HostedServiceForwardingOpenFailure? = null,
)

/**
 * SDK-native provider boundary. Host Binder callers never supply this object. Its engine must
 * retain the existing authenticated packet and reverse-tuple checks and actual write leases.
 * Providing a lane is not evidence of policy commit or cleanup.
 */
internal interface HostedServiceForwardingEngine<Descriptor : Any> : HostedServiceNativeReadSource<Descriptor> {
    val version: Int
    fun open(
        installation: HostedServiceNativeInstall,
        registration: List<HostedServiceRegistrationRegistry.Source<Descriptor>>,
        application: HostedServicePortApplication.Application,
    ): OpenResult

    sealed interface OpenResult {
        class Opened(val lane: EngineLane) : OpenResult
        class NotInstalled(val reason: HostedServiceForwardingOpenFailure? = null) : OpenResult
    }

    interface EngineLane : Closeable {
        /** Thread-safe, nonblocking cancellation of the native admission gate. */
        fun fence() {}
        /** A read-only claim result that remains available while the retired lane is still held. */
        fun claimsReply(packet: ByteArray): Boolean
        fun dispatch(): HostedServiceForwardingWrite
        fun replyClaimed(packet: ByteArray): HostedServiceForwardingReply
    }
}

/** Native implementations classify and conditionally enqueue in one JNI call.
 * Other engines retain the original two-step contract. */
internal interface HostedCombinedReply {
    fun classifyAndReply(packet: ByteArray): HostedServiceForwardingReply
}

/** One control-thread view for a confirmed and still-owned hosted TUN installation. */
internal class HostedServiceForwardingOwner<Descriptor : Any>(
    private val installation: HostedServiceNativeInstall,
    private val current: () -> HostedServiceNativeInstall?,
    val evidence: HostedServicePortEvidence<Descriptor>,
    private val authority: Any,
    private val enabled: () -> Boolean,
    private val sdkEngine: (() -> HostedServiceForwardingEngine<Descriptor>)? = null,
) {
    private val ownerId = HostedServiceForwardingOwnerId()
    private val active = AtomicBoolean(true)
    private val safeCurrent = {
        if (!active.get() || !enabled()) null else current().takeIf(installation::matches)
    }
    fun nativeAvailable(): Boolean = runCatching { sdkEngine?.invoke()?.version == HostedServiceForwardingAdapter.ABI_VERSION }
        .getOrDefault(false)
    fun isCurrent(): Boolean = runCatching { safeCurrent() != null }.getOrDefault(false)
    fun fenceActiveLane() { opened?.revoke() }
    fun retirementComplete(): Boolean = !active.get() && opened?.canReplace() != false
    val registry = HostedServiceRegistrationRegistry(installation, safeCurrent, evidence, authority, enabled)
    @Volatile private var opened: HostedServiceForwardingAdapter? = null

    @Synchronized
    fun prepare(
        actor: Thread,
        registrations: List<HostedServiceRegistrationRegistry.Registration>,
        engine: HostedServiceForwardingEngine<Descriptor>? = sdkEngine?.invoke(),
    ): HostedServiceForwardingAdapter? {
        if (engine?.version != HostedServiceForwardingAdapter.ABI_VERSION || registrations.isEmpty() ||
            registrations.distinct().size != registrations.size || safeCurrent() == null
        ) return null
        if (opened?.canReplace() == false) return null
        val selected = registrations.toList()
        val grant = selected.map { registry.read(authority, it) ?: return null }
        val rules = grant.flatMap { it.rules }
        val selectedBindings = grant.flatMap { it.bindings }
        if (selectedBindings.toSet().size != selectedBindings.size) return null
        // Re-read the whole requested rule set with existing SDK validation. No partial apply.
        val whole = evidence.readRules(true, rules)
        if (evidence.witnessedRules(whole) != rules || evidence.witnessedBindings(whole) != selectedBindings.toSet()) return null
        val route = installation.scope
        val req = HostedServiceForwardingRequest(ownerId, route.installationGeneration,
            route.configurationGeneration, route.authorizationGeneration, rules.map { it.id })
        val readback = HostedServicePortNativeReadback(actor, installation, safeCurrent, evidence, rules, engine, enabled)
        val app = readback.prepare() ?: return null
        lateinit var adapter: HostedServiceForwardingAdapter
        val fence: () -> Unit = { adapter.revoke() }
        adapter = HostedServiceForwardingAdapter(
            req, actor,
            stillOwned = { safeCurrent() != null && selected.all { it.liveForForwarding() } },
            verifyRegistration = {
                selected.zip(grant).all { (id, expected) ->
                    registry.read(authority, id)?.let {
                        it.installationGeneration == expected.installationGeneration && it.version == expected.version &&
                            it.bindings == expected.bindings && it.rules == expected.rules
                    } == true
                }
            },
            nativeOpen = { engine.open(installation, grant, app) },
            actorEntered = { readback.actorLaneEntered(actor, it) },
            beginRetire = readback::retirementRequested,
            actorExited = { readback.actorExited(actor) },
            nativeRead = readback::read,
            terminal = { selected.forEach { it.unwatchForwarding(fence) } },
        )
        selected.forEach { it.watchForwarding(fence) }
        opened = adapter
        return adapter
    }

    /** Synchronously fence access first; cleanup is observed by the old adapter afterwards. */
    fun retire() {
        active.set(false)
        opened?.revoke()
        registry.retire(authority)
    }
}

/**
 * Same-session adapter for the original hosted actor. Start and poll outside the TUN write lock.
 * Packet methods only run on that actor. An operation admitted before revoke may settle under
 * its existing native lease; no later operation is admitted. Closing and cleanup are separate.
 */
class HostedServiceForwardingAdapter internal constructor(
    val request: HostedServiceForwardingRequest,
    private val actor: Thread,
    private val stillOwned: () -> Boolean,
    private val verifyRegistration: () -> Boolean,
    private val nativeOpen: () -> HostedServiceForwardingEngine.OpenResult,
    private val actorEntered: (Closeable?) -> Unit,
    private val beginRetire: () -> Unit,
    private val actorExited: () -> Unit,
    private val nativeRead: () -> HostedServiceApplicationStatus,
    private val terminal: () -> Unit,
) {
    companion object { const val ABI_VERSION = 1 }

    private val stopped = AtomicBoolean(false)
    private val applied = AtomicBoolean(false)
    private val attempted = AtomicBoolean(false)
    private val notInstalled = AtomicReference<HostedServiceForwardingEngine.OpenResult.NotInstalled?>()
    private val completed = AtomicBoolean(false)
    @Volatile private var laneFence: HostedServiceForwardingEngine.EngineLane? = null

    /** Safe to call from an owner/revocation callback. Does not wait for the actor or Binder. */
    fun revoke() {
        stopped.set(true)
        runCatching { laneFence?.fence() }
    }

    private fun permitted(): Boolean = !stopped.get() && runCatching(stillOwned).getOrDefault(false)

    /** Read on the owner/control path. Missing or stale receipts never arm packet writes. */
    @Synchronized
    fun readReceipt(): HostedServiceForwardingReceipt {
        if (!permitted() || !runCatching(verifyRegistration).getOrDefault(false)) revoke()
        if (stopped.get()) beginRetire()
        var status = readNativeOrDisable()
        if (!permitted() && status.state != HostedServiceApplicationState.Disabled) {
            revoke()
            beginRetire()
            status = readNativeOrDisable()
        }
        if (status.state == HostedServiceApplicationState.Disabled && status.cleanup != HostedServiceCleanupState.None) revoke()
        applied.set(permitted() && status.state == HostedServiceApplicationState.Applied)
        val unopened = notInstalled.get()
        val cleanup = when {
            unopened != null -> HostedServiceCleanupState.NotInstalled
            // A stop or unknown open failure has already fenced writes. None is
            // not proof of withdrawal and must not return to Prepared.
            stopped.get() && status.cleanup == HostedServiceCleanupState.None -> HostedServiceCleanupState.Pending
            else -> status.cleanup
        }
        if ((cleanup == HostedServiceCleanupState.Withdrawn || cleanup == HostedServiceCleanupState.NotInstalled) &&
            completed.compareAndSet(false, true)) terminal()
        val application = status.state.takeIf { cleanup == HostedServiceCleanupState.None }
            ?: HostedServiceApplicationState.Disabled
        return HostedServiceForwardingReceipt(request, application, cleanup, unopened?.reason)
    }

    private fun readNativeOrDisable(): HostedServiceApplicationStatus = runCatching(nativeRead).getOrElse {
        revoke()
        HostedServiceApplicationStatus(request.installationGeneration, HostedServiceApplicationState.Disabled,
            HostedServiceCleanupState.Pending)
    }

    /** Open once on the existing actor, before entering its write lock. */
    fun openLane(): HostedServiceForwardingLane? {
        if (Thread.currentThread() !== actor || !attempted.compareAndSet(false, true)) return null
        val opened = if (permitted() && runCatching(verifyRegistration).getOrDefault(false)) {
            runCatching(nativeOpen).getOrNull()
        } else HostedServiceForwardingEngine.OpenResult.NotInstalled()
        val engine = (opened as? HostedServiceForwardingEngine.OpenResult.Opened)?.lane
        // Report the real lane even if revocation raced native open, so only it can withdraw.
        actorEntered(engine)
        if (engine == null) {
            revoke()
            actorExited()
            // A definitive failure means native open left no lane. Exceptions keep cleanup pending.
            notInstalled.set(opened as? HostedServiceForwardingEngine.OpenResult.NotInstalled)
            return null
        }
        laneFence = engine
        val lane = GuardedLane(engine)
        if (!permitted()) {
            lane.close()
            return null
        }
        return lane
    }

    /** On an actor which never entered the lane, finish the prepared attempt explicitly. */
    fun skipLane(): Boolean {
        if (Thread.currentThread() !== actor || !attempted.compareAndSet(false, true)) return false
        revoke()
        actorEntered(null)
        actorExited()
        notInstalled.set(HostedServiceForwardingEngine.OpenResult.NotInstalled())
        return true
    }

    internal fun canReplace(): Boolean = completed.get()

    private inner class GuardedLane(private val engine: HostedServiceForwardingEngine.EngineLane) :
        HostedServiceForwardingLane {
        private var closed = false

        private fun mayOperate(): Boolean = Thread.currentThread() === actor && !closed && applied.get() && permitted()

        override fun dispatch(): HostedServiceForwardingWrite {
            if (!mayOperate()) return HostedServiceForwardingWrite.Denied
            return runCatching(engine::dispatch).getOrElse {
                // A JNI exception only retires the optional service lane.
                // Its cleanup still has to be confirmed by native readback.
                revoke()
                HostedServiceForwardingWrite.Denied
            }
        }

        override fun reply(packet: ByteArray): HostedServiceForwardingReply {
            if (Thread.currentThread() !== actor || closed) return HostedServiceForwardingReply.Denied
            return runCatching {
                when {
                    engine is HostedCombinedReply && mayOperate() -> engine.classifyAndReply(packet)
                    // A retired lane is still responsible for classification.
                    !engine.claimsReply(packet) -> HostedServiceForwardingReply.Unclaimed
                    engine !is HostedCombinedReply && mayOperate() -> engine.replyClaimed(packet)
                    else -> HostedServiceForwardingReply.Denied
                }
            }.getOrElse {
                revoke()
                HostedServiceForwardingReply.Denied
            }
        }

        override fun close() {
            check(Thread.currentThread() === actor)
            if (closed) return
            closed = true
            revoke()
            try {
                engine.close()
            } finally {
                laneFence = null
                actorExited()
            }
        }
    }
}
