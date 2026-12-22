package org.rusttier.android

import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants.*
import android.system.StructPollfd
import java.io.Closeable
import java.io.FileDescriptor
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch

/** The target side of a mapping. All listeners live on the two addresses of this installed VPN. */
internal class HostedPortRelay private constructor(
    private val current: () -> Boolean,
    private val tunnelIndex: Int,
    private val loopbackIndex: Int,
    private val connectTcp: (Socket, InetSocketAddress) -> Boolean,
    private val connectUdp: (DatagramSocket, InetSocketAddress) -> Boolean,
) : Closeable {
    private class Listener(
        val fd: FileDescriptor,
        val target: InetSocketAddress,
        val allowed: (InetAddress) -> Boolean,
        val protocol: MappedTransport,
        val registered: Boolean,
    ) {
        private val closed = AtomicBoolean()
        val port get() = (Os.getsockname(fd) as InetSocketAddress).port
        val udp = HashMap<InetSocketAddress, UdpFlow>()
        fun close() { if (closed.compareAndSet(false, true)) runCatching { Os.close(fd) } }
    }

    private abstract class Flow(udp: Boolean) : Closeable {
        val activity = HostedRelayActivity(udp)
        val closed = AtomicBoolean()
        final override fun close() {
            if (closed.compareAndSet(false, true)) shutdown()
        }
        abstract fun shutdown()
    }

    private class UdpFlow : Flow(true) {
        val socket = DatagramSocket(null)
        val outgoing = HostedDatagramQueue()
        override fun shutdown() {
            outgoing.cancel()
            socket.close() // wake the blocking receiver even when the target stays silent
        }
    }

    private class TcpFlow(val incoming: FileDescriptor, val outgoing: Socket) : Flow(false) {
        override fun shutdown() {
            runCatching { Os.shutdown(incoming, SHUT_RDWR) }
            runCatching { Os.close(incoming) }
            runCatching(outgoing::close)
        }
    }

    private val workers = CoroutineScope(SupervisorJob() + Dispatchers.IO.limitedParallelism(65))
    private val active = AtomicBoolean()
    private val retired = AtomicBoolean()
    private val stopped = AtomicBoolean()
    private val released = AtomicBoolean()
    private val lock = Any()
    private val flows = linkedSetOf<Flow>()
    // Aggregate by cause only. Queuing is not delivery and no endpoint is recorded.
    internal val slotFull = AtomicLong()
    internal val idleExpired = AtomicLong()
    internal val udpQueueFull = AtomicLong()
    internal val udpTargetFailed = AtomicLong()
    internal val udpReplyFailed = AtomicLong()
    private val listeners = mutableListOf<Listener>()
    private class LocalEntry(val address: Inet4Address, val port: Int, val target: InetSocketAddress,
        val sources: Set<InetAddress>, val protocol: MappedTransport)
    private val localEntries = mutableListOf<LocalEntry>()
    val bindings = mutableListOf<HostedServiceForwardingBinding>()
    val rules = mutableListOf<NetworkPortBinding>()
    data class NetworkPortBinding(val protocol: HostedServiceProtocol, val first: Int, val last: Int, val targetFirst: Int)

    private fun permitted() = !retired.get() && active.get() && current()

    /** The SDK has reported the matching request Applied. Preparation alone starts no relay I/O. */
    @Synchronized
    fun activate(): Boolean {
        if (retired.get() || !current()) return false
        if (active.get()) return true
        try {
            for (entry in localEntries) {
                listeners += listen(entry.address, entry.port, entry.target, entry.sources::contains, entry.protocol, registered = false)
            }
        } catch (_: Exception) {
            retire()
            return false
        }
        if (!current() || retired.get()) {
            retire()
            return false
        }
        active.set(true)
        workers.launch { receive() }
        return true
    }

    fun fence() { retired.set(true) }

    /** Stop local acceptance immediately. Hold registered descriptors until native cleanup. */
    @Synchronized
    fun retire() {
        fence()
        if (!stopped.compareAndSet(false, true)) return
        listeners.filterNot { it.registered }.forEach(Listener::close)
        val stale = synchronized(lock) { flows.toList().also { flows.clear() } }
        stale.forEach { runCatching(it::close) }
        workers.cancel()
    }

    /** Use only after a terminal SDK cleanup receipt or before any request was made. */
    override fun close() {
        retire()
        if (!released.compareAndSet(false, true)) return
        listeners.forEach(Listener::close)
        bindings.forEach { runCatching(it.borrowed::close) }
    }

    private fun own(flow: Flow) = synchronized(lock) {
        when {
            !permitted() -> false
            flows.size < 32 -> flows.add(flow)
            else -> { slotFull.incrementAndGet(); false }
        }
    }

    private fun release(flow: Flow) {
        synchronized(lock) { flows.remove(flow) }
        runCatching(flow::close)
    }

    private fun receive() {
        val poll = listeners.map { listener -> StructPollfd().apply { fd = listener.fd; events = POLLIN.toShort() } }
            .toTypedArray()
        val buffer = ByteArray(65507)
        var checked = System.nanoTime()
        try {
            while (permitted()) {
                val ready = Os.poll(poll, 250)
                val now = System.nanoTime()
                if (now - checked >= 250_000_000L) {
                    checked = now
                    // Even a permanently readable listener must yield idle slots.
                    // Never close a socket while holding the ownership lock.
                    val expired = synchronized(lock) { flows.filter { it.activity.expire(now) } }
                    for (flow in expired) {
                        idleExpired.incrementAndGet()
                        release(flow)
                    }
                }
                if (ready <= 0) continue
                for ((index, descriptor) in poll.withIndex()) {
                    if (!permitted()) return
                    if (descriptor.revents.toInt() and POLLIN == 0) continue
                    val listener = listeners[index]
                    try {
                        if (listener.protocol == MappedTransport.TCP) accept(listener) else datagram(listener, buffer)
                    } catch (failure: ErrnoException) {
                        if (failure.errno !in setOf(EAGAIN, EINTR, ECONNABORTED)) throw failure
                    }
                }
            }
        } catch (_: Exception) {
            if (permitted()) retire()
        }
    }

    private fun accept(listener: Listener) {
        val accepted = Os.accept(listener.fd, null)
        val endpoint = runCatching { Os.getpeername(accepted) as InetSocketAddress }.getOrNull()
        if (endpoint?.address?.let(listener.allowed) != true) {
            Os.close(accepted)
            return
        }
        // Keep listeners nonblocking, but give each accepted stream its own blocking pumps.
        try {
            val flags = Os.fcntlInt(accepted, F_GETFL, 0)
            Os.fcntlInt(accepted, F_SETFL, flags and O_NONBLOCK.inv())
        } catch (failure: Exception) {
            Os.close(accepted)
            throw failure
        }
        val flow = TcpFlow(accepted, Socket())
        if (!own(flow)) flow.close()
        else workers.launch { tcpFlow(flow, listener.target) }
    }

    private suspend fun tcpFlow(flow: TcpFlow, target: InetSocketAddress) {
        try {
            val tcp = flow.outgoing
            if (!permitted() || !connectTcp(tcp, target) || tcp.remoteSocketAddress != target || !permitted()) return
            // Each half has its own bounded buffer. EOF shuts down only the matching output.
            coroutineScope {
                launch {
                    try {
                        val bytes = ByteArray(16 * 1024)
                        val output = tcp.getOutputStream()
                        while (permitted()) {
                            val size = Os.read(flow.incoming, bytes, 0, bytes.size)
                            if (size == 0) break
                            if (permitted()) {
                                output.write(bytes, 0, size)
                                flow.activity.progress(fromPeer = true)
                            }
                        }
                        if (permitted()) tcp.shutdownOutput()
                    } catch (_: Exception) { flow.close() }
                }
                launch {
                    try {
                        val bytes = ByteArray(16 * 1024)
                        val input = tcp.getInputStream()
                        while (permitted()) {
                            val size = input.read(bytes)
                            if (size < 0) break
                            var sent = 0
                            while (sent < size && permitted()) {
                                val count = Os.write(flow.incoming, bytes, sent, size - sent)
                                if (count <= 0) throw IOException("No relay progress")
                                sent += count
                                flow.activity.progress(fromPeer = false)
                            }
                        }
                        if (permitted()) Os.shutdown(flow.incoming, SHUT_WR)
                    } catch (_: Exception) { flow.close() }
                }
            }
        } catch (_: Exception) {
            // A failed target connection closes just this stream.
        } finally {
            release(flow)
        }
    }

    private fun datagram(listener: Listener, bytes: ByteArray) {
        val from = InetSocketAddress(0)
        val size = Os.recvfrom(listener.fd, bytes, 0, bytes.size, 0, from)
        if (!listener.allowed(from.address) || !permitted()) return
        val sessions = listener.udp
        val flow = synchronized(sessions) { sessions[from]?.takeUnless { it.closed.get() } } ?: run {
            val candidate = try {
                UdpFlow()
            } catch (_: IOException) {
                udpTargetFailed.incrementAndGet()
                return
            }
            if (!own(candidate)) {
                candidate.close()
                return
            }
            synchronized(sessions) { sessions[from] = candidate }
            workers.launch { udpFlow(listener, from, candidate) }
            candidate
        }
        // A slow bind or send must not stall TCP accept or any other listener.
        if (permitted() && !flow.outgoing.offer(bytes, size) && !flow.closed.get()) udpQueueFull.incrementAndGet()
    }

    private suspend fun udpFlow(listener: Listener, from: InetSocketAddress, flow: UdpFlow) {
        val socket = flow.socket
        try {
            if (!permitted() || flow.closed.get()) return
            if (!connectUdp(socket, listener.target) || socket.remoteSocketAddress != listener.target) {
                udpTargetFailed.incrementAndGet()
                return
            }
            coroutineScope {
                // One sender preserves packet order. Either pump closing wakes
                // its sibling before coroutineScope waits for child completion.
                launch {
                    try {
                        while (permitted() && !flow.closed.get()) {
                            val data = flow.outgoing.next() ?: break
                            if (!permitted() || flow.closed.get()) break
                            socket.send(DatagramPacket(data, data.size, listener.target))
                            flow.activity.progress(fromPeer = true)
                        }
                    } catch (_: Exception) {
                        if (permitted() && !flow.closed.get()) udpTargetFailed.incrementAndGet()
                    } finally {
                        flow.close()
                    }
                }
                try {
                    val packet = DatagramPacket(ByteArray(65507), 65507)
                    while (permitted() && !flow.closed.get()) {
                        packet.length = packet.data.size
                        socket.receive(packet)
                        if (!permitted() || flow.closed.get()) break
                        try {
                            Os.sendto(listener.fd, packet.data, 0, packet.length, 0, from)
                            flow.activity.progress(fromPeer = false)
                        } catch (failure: ErrnoException) {
                            udpReplyFailed.incrementAndGet()
                            // One full nonblocking receive-side socket loses a
                            // datagram, not the rest of the source's session.
                            if (failure.errno != EAGAIN && failure.errno != EINTR) break
                        }
                    }
                } catch (_: Exception) {
                    if (permitted() && !flow.closed.get()) udpTargetFailed.incrementAndGet()
                } finally {
                    flow.close()
                }
            }
        } catch (_: Exception) {
            if (permitted() && !flow.closed.get()) udpTargetFailed.incrementAndGet()
        } finally {
            synchronized(listener.udp) { listener.udp.remove(from, flow) }
            release(flow)
        }
    }

    private fun listen(
        address: Inet4Address, port: Int, target: InetSocketAddress, allowed: (InetAddress) -> Boolean, protocol: MappedTransport,
        registered: Boolean,
    ): Listener {
        check(current() && !retired.get())
        val tcp = protocol == MappedTransport.TCP
        val fd = Os.socket(AF_INET, (if (tcp) SOCK_STREAM else SOCK_DGRAM) or SOCK_CLOEXEC or SOCK_NONBLOCK, 0)
        try {
            val index = if (registered) tunnelIndex else loopbackIndex
            // Linux UAPI asm-generic/socket.h. Set before bind and never fall back to an IP-only listener.
            Os.setsockoptInt(fd, SOL_SOCKET, BIND_TO_INTERFACE_INDEX, index)
            Os.bind(fd, address, port)
            if (tcp) Os.listen(fd, 16)
            return Listener(fd, target, allowed, protocol, registered)
        } catch (failure: Exception) {
            runCatching { Os.close(fd) }
            throw failure
        }
    }

    private fun reserveRemote(
        local: Inet4Address, targets: List<InetSocketAddress>, allowed: (InetAddress) -> Boolean, protocol: MappedTransport,
        forbidden: Set<Int>,
    ): List<Listener> {
        // Ask Android to pick the first unused port. A short rule requires consecutive
        // private endpoints on this same TUN address. Retry only local bind collisions.
        repeat(8) {
            val pending = mutableListOf<Listener>()
            try {
                val first = listen(local, 0, targets.first(), allowed, protocol, registered = true)
                pending += first
                val base = first.port
                if (base + targets.lastIndex > 65535 ||
                    (base..base + targets.lastIndex).any(forbidden::contains)
                ) throw IOException("Relay range overlaps a local target")
                targets.drop(1).forEachIndexed { offset, target ->
                    pending += listen(local, base + offset + 1, target, allowed, protocol, registered = true)
                }
                return pending
            } catch (failure: Exception) {
                pending.forEach(Listener::close)
                if (failure is ErrnoException && failure.errno != EADDRINUSE) throw failure
                if (!current() || retired.get()) throw failure
            }
        }
        throw IOException("Could not reserve the relay range")
    }

    companion object {
        private const val BIND_TO_INTERFACE_INDEX = 62 // SO_BINDTOIFINDEX

        fun prepare(
            local: Inet4Address,
            entrance: Inet4Address,
            tunnelIndex: Int,
            loopbackIndex: Int,
            localSources: Set<InetAddress>,
            sources: PortSourceSubnets,
            drafts: List<PortMappingDraft>,
            current: () -> Boolean,
            tcp: (Socket, InetSocketAddress) -> Boolean,
            udp: (DatagramSocket, InetSocketAddress) -> Boolean,
        ): HostedPortRelay? {
            if (tunnelIndex <= 0 || loopbackIndex <= 0) return null
            val relay = HostedPortRelay(current, tunnelIndex, loopbackIndex, tcp, udp)
            return try {
                for (draft in drafts) {
                    val address = checkNotNull(draft.targetAddress?.let(PortMappingDraft::parseTarget))
                    val targets = draft.service.map { InetSocketAddress(address, it) }
                    val proto = if (draft.transport == MappedTransport.TCP) HostedServiceProtocol.Tcp else HostedServiceProtocol.Udp
                    for ((offset, port) in draft.entry.withIndex()) {
                        relay.localEntries += LocalEntry(entrance, port, targets[offset], localSources, draft.transport)
                    }
                    val forbidden = drafts.filter {
                        it.transport == draft.transport && it.targetAddress == local.hostAddress
                    }.flatMap { it.service.toList() }.toSet()
                    val remote = relay.reserveRemote(local, targets, sources::permits, draft.transport, forbidden)
                    relay.listeners += remote
                    for (listener in remote) {
                        relay.bindings += HostedServiceForwardingBinding(proto, listener.port, ParcelFileDescriptor.dup(listener.fd))
                    }
                    relay.rules += NetworkPortBinding(proto, draft.entry.first, draft.entry.last, remote.first().port)
                }
                relay
            } catch (_: Exception) {
                relay.close()
                null
            }
        }
    }
}
