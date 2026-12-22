package org.rusttier.android

import org.json.JSONObject

/** The callback bridge and session share this store for the lifetime of one hosted owner. */
internal class HostedMoonRequests(private val owner: Any) {
    private val reducers = linkedMapOf<HostedMoonTarget, HostedMoonTerminals>()
    private var generation = 0L
    private var closed = false

    @Synchronized
    fun generation(): Long = generation

    @Synchronized
    fun current(
        target: HostedMoonTarget, epoch: Long, binding: Long, observedGeneration: Long, nowMs: Long,
    ): HostedMoonTerminals? {
        if (closed || observedGeneration != generation || epoch <= 0 || binding <= 0) return null
        if (reducers.values.any { !it.matchesScope(epoch, binding) }) retire(nowMs)
        reducers[target]?.let { return it }
        if (reducers.size == MAX_TARGETS) {
            val idle = reducers.entries.firstOrNull { !it.value.hasActive() } ?: return null
            idle.value.retire(nowMs)
            reducers.remove(idle.key)
        }
        return HostedMoonTerminals(target, epoch, binding, owner).also { reducers[target] = it }
    }

    /** Native enqueue only: registration must precede delivery from the native worker. */
    @Synchronized
    fun submit(
        target: HostedMoonTarget, epoch: Long, binding: Long, request: HostedMoonTerminals.Request,
        leg: HostedMoonTerminals.Leg, enqueue: (qualification: Long?) -> Long?,
    ): Long? = reducers[target]?.takeIf { it.matchesScope(epoch, binding) }?.submit(request, leg, enqueue)

    @Synchronized
    fun cancel(
        target: HostedMoonTarget, epoch: Long, binding: Long, request: HostedMoonTerminals.Request,
        source: HostedMoonTerminals.Cancellation, nowMs: Long, cancelNative: (Long) -> Unit,
    ): HostedMoonTerminals.Terminal? = reducers[target]?.takeIf { it.matchesScope(epoch, binding) }
        ?.cancelOwned(request, source, nowMs, cancelNative)

    /** Ingest before forwarding the raw callback to the host, whether or not a screen is attached. */
    @Synchronized
    fun publish(encoded: String, nowMs: Long) {
        if (reducers.isEmpty()) return
        val reply = runCatching { JSONObject(encoded) }.getOrNull() ?: return
        for (reducer in reducers.values) reducer.collect(reply, nowMs)
    }

    @Synchronized
    fun retire(nowMs: Long) {
        generation++
        for (reducer in reducers.values) reducer.retire(nowMs)
        reducers.clear()
    }

    @Synchronized
    fun close(nowMs: Long) {
        closed = true
        retire(nowMs)
    }

    private companion object {
        const val MAX_TARGETS = 8
    }
}
