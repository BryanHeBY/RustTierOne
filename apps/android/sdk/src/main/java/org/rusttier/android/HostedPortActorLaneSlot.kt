package org.rusttier.android

import java.io.Closeable

/** A single optional SDK lane owned by the existing TUN packet actor. */
internal class HostedPortActorLaneSlot<Lane : Closeable> {
    internal class Plan<Lane : Closeable>(
        val current: () -> Boolean,
        val open: () -> Lane?,
        // True means that an SDK request exists and must provide a terminal receipt.
        val skip: () -> Boolean,
        val fence: () -> Unit,
        val replyScope: HostedPortReplyScope,
    )

    private class Entry<Lane : Closeable>(val plan: Plan<Lane>) {
        var lane: Lane? = null
        var armed = false
        var attempted = false
        var retired = false
        var finished = false
    }

    private val lock = Any()
    private var entry: Entry<Lane>? = null
    private var stopped = false
    // Old reply claims last for this TUN. Releasing a lane must not turn a
    // delayed reply from one of its relay ports into ordinary proxy traffic.
    private val retiredPolicies = linkedSetOf<HostedPortReplyScope>()

    /** Owner/control path. A replaced lane must settle before the next new lane can enter. */
    fun stage(plan: Plan<Lane>): Boolean = synchronized(lock) {
        if (stopped || entry != null || !plan.current()) return false
        entry = Entry(plan)
        true
    }

    /** Commit only after the borrowed bindings and the SDK request have been associated. */
    fun arm(plan: Plan<Lane>): Boolean = synchronized(lock) {
        val selected = entry?.takeIf { it.plan === plan && !it.armed && !it.retired } ?: return false
        if (stopped || !plan.current()) return false
        selected.armed = true
        true
    }

    /** Fence before waking the actor. The SDK callback is nonblocking. */
    fun retire(plan: Plan<Lane>): Boolean {
        synchronized(lock) {
            val active = entry?.takeIf { it.plan === plan && !it.retired } ?: return false
            active.retired = true
        }
        runCatching(plan.fence)
        return true
    }

    /** At the actor loop boundary, outside the packet-write lock. */
    fun reconcile(): Lane? {
        val selected = synchronized(lock) { entry } ?: return null
        if (!selected.plan.current()) retire(selected.plan)
        val start = synchronized(lock) {
            if (selected.finished) return null
            if (!selected.armed && !selected.retired) return null
            if (selected.attempted) {
                if (!selected.retired) return selected.lane
                false
            } else {
                selected.attempted = true
                true
            }
        }
        var needsSdkSettlement = true
        if (start) {
            if (synchronized(lock) { selected.retired }) {
                needsSdkSettlement = selected.plan.skip()
            } else {
                val lane = selected.plan.open()
                synchronized(lock) {
                    if (lane != null) retiredPolicies += selected.plan.replyScope
                    selected.lane = lane
                    if (!selected.retired && lane != null) return lane
                }
            }
        }
        retire(selected.plan)
        val closing = synchronized(lock) { selected.lane.also { selected.lane = null } }
        // The actor will not call this lane again. If close failed, the
        // owner still waits for native settlement before releasing the slot.
        runCatching { closing?.close() }
        synchronized(lock) {
            selected.finished = true
            if (!needsSdkSettlement && entry === selected) entry = null
        }
        return null
    }

    /** An operation remains owned after close until the SDK has reported terminal settlement. */
    fun settled(plan: Plan<Lane>): Boolean = synchronized(lock) {
        if (entry?.let { it.plan === plan && it.retired && it.finished } != true) return false
        entry = null
        true
    }

    /**
     * Scope the call before entering the optional service lane. JNI failures
     * are only meaningful for mapped replies and cannot deny ordinary RT.
     * Retired replies stay owned even when there is no live service lane.
     */
    fun consumeReply(packet: ByteArray, submit: () -> Unit): Boolean {
        if (retiredPolicies.none { it.protects(packet) }) return false
        // A broken optional lane cannot stop the shared actor or release a
        // claimed reply to an ordinary egress.
        runCatching(submit)
        return true
    }

    /** Actor exit. Includes a skipped attempt which never opened. */
    fun stop() {
        val plan = synchronized(lock) { stopped = true; entry?.plan } ?: return
        retire(plan)
        reconcile()
    }
}
