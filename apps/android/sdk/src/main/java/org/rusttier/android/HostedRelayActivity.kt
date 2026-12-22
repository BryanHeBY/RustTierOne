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
