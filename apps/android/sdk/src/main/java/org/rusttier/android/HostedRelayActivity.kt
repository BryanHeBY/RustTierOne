package org.rusttier.android

import java.util.concurrent.TimeUnit
import kotlinx.coroutines.channels.Channel

/** A receive timeout cannot see one-way sends. Sample both pumps from the
 * listener's monotonic poll loop. UDP replies must not prolong an association
 * after its last ingress lease. For TCP, ACKs are consumed by the kernel. */
internal class HostedRelayActivity(private val udp: Boolean, now: Long = System.nanoTime()) {
    private var ingress = now
    private var activity = now
    private var expired = false

    @Synchronized
    fun progress(fromPeer: Boolean, now: Long = System.nanoTime()) {
        if (expired) return
        if (fromPeer && now - ingress > 0) ingress = now
        if (now - activity > 0) activity = now
    }

    @Synchronized
    fun expire(now: Long): Boolean {
        val idle = if (udp) 30L else 60L
        if (now - activity >= TimeUnit.SECONDS.toNanos(idle) ||
            (udp && now - ingress >= TimeUnit.SECONDS.toNanos(60))
        ) expired = true
        return expired
    }
}

/** At most eight datagrams and 256 KiB waiting per target. The poller's
 * receive buffer is reused immediately, so only owned bytes can be queued. */
internal class HostedDatagramQueue {
    private val channel = Channel<ByteArray>(8)
    private var bytes = 0

    @Synchronized
    fun offer(buffer: ByteArray, size: Int): Boolean {
        if (size > 256 * 1024 - bytes || channel.trySend(buffer.copyOf(size)).isFailure) return false
        bytes += size
        return true
    }

    suspend fun next(): ByteArray? {
        val packet = channel.receiveCatching().getOrNull() ?: return null
        synchronized(this) { bytes -= packet.size }
        return packet
    }

    fun cancel() = channel.cancel()
}

/**
 * Coordinates descriptor shutdown and close across concurrent callers.
 * While closing, `onRetire` runs once before `onClose` can ever execute,
 * and `onClose` only runs after every acquired lease has been released.
 */
internal class HostedDescriptorGate<T>(
    private val descriptor: T,
    private val onRetire: (T) -> Unit = {},
    private val onClose: (T) -> Unit,
) {
    private val lock = Any()
    private var inFlight = 0
    private var closing = false
    private var closed = false

    fun acquire(): T? = synchronized(lock) {
        if (closing || closed) return null
        inFlight++
        descriptor
    }

    fun release() {
        var closeNow = false
        synchronized(lock) {
            check(inFlight > 0)
            inFlight--
            if (closing && inFlight == 0 && !closed) {
                closed = true
                closeNow = true
            }
        }
        if (closeNow) runCatching { onClose(descriptor) }
    }

    inline fun <R> use(block: (T) -> R): R? {
        val target = acquire() ?: return null
        return try {
            block(target)
        } finally {
            release()
        }
    }

    fun requestClose() {
        var retireNow = false
        var closeNow = false
        synchronized(lock) {
            if (!closing) {
                closing = true
                retireNow = true
                // Keep inFlight >= 1 while onRetire runs so a concurrent release()
                // cannot execute onClose before or alongside onRetire.
                inFlight++
            } else if (inFlight == 0 && !closed) {
                closed = true
                closeNow = true
            }
        }
        if (retireNow) {
            try {
                runCatching { onRetire(descriptor) }
            } finally {
                release()
            }
        } else if (closeNow) {
            runCatching { onClose(descriptor) }
        }
    }
}

internal val hostedReservedDebugPorts = setOf(5037, 5554, 5555)

internal fun relayRangeAvailable(base: Int, count: Int, forbidden: Set<Int>): Boolean =
    base in 1..65535 && count > 0 && base + count - 1 <= 65535 &&
        (base until base + count).none { it in forbidden || it in hostedReservedDebugPorts }
