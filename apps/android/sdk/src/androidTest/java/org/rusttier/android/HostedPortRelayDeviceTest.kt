package org.rusttier.android

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.NetworkCapabilities
import android.net.RouteInfo
import android.net.VpnService
import android.os.Binder
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.DataInputStream
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith

private const val TIMEOUT_MS = 5_000
private const val ENTRY_PORT = 31741
private val first = InetAddress.getByName("10.77.22.10") as Inet4Address
private val second = InetAddress.getByName("10.77.22.11") as Inet4Address
private val loopback = InetAddress.getByName("127.0.0.1")

/** Only the instrumentation APK owns a VPN. No default route, DNS server or other app is included. */
class EntranceTestVpnService : VpnService() {
    class LocalBinder(val service: EntranceTestVpnService) : Binder()

    override fun onBind(intent: Intent): IBinder? =
        if (intent.action == SERVICE_INTERFACE) super.onBind(intent) else LocalBinder(this)

    fun openTunnel(): ParcelFileDescriptor = checkNotNull(
        Builder().setSession("RustTier SDK relay test")
            .addAllowedApplication(packageName)
            .addAddress(first, 24)
            .addAddress(second, 24)
            .addRoute(InetAddress.getByName("10.77.22.0"), 24)
            .setMtu(1400)
            .establish(),
    )
}

/** Exercise local access to the real relay. Native authorization receipts are fixture inputs,
 * not evidence of a remote peer or controller. All traffic stays on this emulator. */
@RunWith(AndroidJUnit4::class)
class HostedPortRelayDeviceTest {
    @Test
    fun switchingActiveEntranceRetiresBothProtocolsBeforeRebinding() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertNull("Grant ACTIVATE_VPN to the test APK first", VpnService.prepare(context))
        val bound = CountDownLatch(1)
        lateinit var vpn: EntranceTestVpnService
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, binder: IBinder) {
                vpn = (binder as EntranceTestVpnService.LocalBinder).service
                bound.countDown()
            }
            override fun onServiceDisconnected(name: ComponentName) = Unit
        }
        val service = Intent(context, EntranceTestVpnService::class.java)
        assertTrue(context.bindService(service, connection, Context.BIND_AUTO_CREATE))
        try {
            assertTrue("Test VPN did not bind", bound.await(10, TimeUnit.SECONDS))
            vpn.openTunnel().use { tun ->
                ServerSocket(0, 4, loopback).use { tcp ->
                    DatagramSocket(InetSocketAddress(loopback, 0)).use { udp ->
                        exerciseSwitch(vpn, tun, tcp, udp)
                    }
                }
            }
        } finally {
            context.unbindService(connection)
        }
    }

    private fun exerciseSwitch(
        vpn: EntranceTestVpnService,
        tun: ParcelFileDescriptor,
        tcp: ServerSocket,
        udp: DatagramSocket,
    ) = runBlocking {
        val tunnel = checkNotNull(NetworkInterface.getByInetAddress(first))
        assertEquals(tunnel.index, NetworkInterface.getByInetAddress(second).index)
        // establish() returns a valid fd before Android has published the VPN's
        // routes. Match the installation evidence required by AndroidHostedProof.
        val connectivity = checkNotNull(vpn.getSystemService(ConnectivityManager::class.java))
        val prefix = IpPrefix(first, 24)
        @Suppress("DEPRECATION")
        fun installed() = connectivity.allNetworks.any { network ->
            val capabilities = connectivity.getNetworkCapabilities(network) ?: return@any false
            val link = connectivity.getLinkProperties(network) ?: return@any false
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                capabilities.ownerUid == Process.myUid() && link.interfaceName == tunnel.name &&
                link.linkAddresses.map { it.address }.containsAll(listOf(first, second)) &&
                link.routes.any { it.destination == prefix && it.type == RouteInfo.RTN_UNICAST }
        }
        withTimeout(10_000) { while (!installed()) delay(25) }
        val lo = checkNotNull(NetworkInterface.getByName("lo"))
        assertTrue(lo.isLoopback && lo.index != tunnel.index)
        val drafts = listOf(
            checkNotNull(PortMappingDraft.validate(MappedTransport.TCP, "$ENTRY_PORT", "${tcp.localPort}", loopback.hostAddress)),
            checkNotNull(PortMappingDraft.validate(MappedTransport.UDP, "$ENTRY_PORT", "${udp.localPort}", loopback.hostAddress)),
        )
        fun installation(sequence: Long, entrance: Inet4Address) =
            HostedServiceForwardingInstallation(sequence, 3, 9, 7, tun.fd, entrance, first, 24)
        val old = installation(1, first)
        val next = installation(2, second)
        fun open(target: HostedServiceForwardingInstallation, state: HostedPortAttemptState): HostedPortRelay =
            checkNotNull(HostedPortRelay.prepare(
                target.local, target.entrance, tunnel.index, lo.index, setOf(first, second, loopback),
                PortSourceSubnets.AllAuthorized, drafts, { state.enabled && tun.fileDescriptor.valid() },
                tcp = { socket, endpoint ->
                    socket.tcpNoDelay = true
                    endpoint.address == loopback && vpn.protect(socket) &&
                        run { socket.connect(endpoint, TIMEOUT_MS); true }
                },
                udp = { socket, endpoint ->
                    endpoint.address == loopback && vpn.protect(socket) && run { socket.connect(endpoint); true }
                },
            )) { "Failed to reserve TCP and UDP on the test TUN" }

        val active = HostedPortAttemptState(9, 2)
        open(old, active).use { relay ->
            val request = activate(old, relay, active)
            assertEcho(first, tcp, udp)
            assertTunEcho(tun, old, relay, udp)
            assertClosed(second, udp)
            assertNull(active.prepareReplacement(old, next, validate = {
                if (tun.fileDescriptor.valid()) null else "binding_unconfirmed"
            }, retireLane = {
                relay.retire()
                launch { confirmRelease(relay, active, request) }
            }))
            assertTrue(active.observation().retirementConfirmed)
            assertClosed(first, udp)
        }
        val switched = HostedPortAttemptState(9, 2)
        open(next, switched).use { relay ->
            val request = activate(next, relay, switched)
            assertEcho(second, tcp, udp)
            assertTunEcho(tun, next, relay, udp)
            assertClosed(first, udp)
            assertTrue(switched.stop(null))
            relay.retire()
            confirmRelease(relay, switched, request)
            assertClosed(second, udp)
        }
        // Reuse the original public port before a server-initiated close has
        // expired from TCP TIME_WAIT. A switch back must not need a delay.
        val back = installation(3, first)
        val restored = HostedPortAttemptState(9, 2)
        open(back, restored).use { relay ->
            val request = activate(back, relay, restored)
            assertEcho(first, tcp, udp)
            assertClosed(second, udp)
            assertTrue(restored.stop(null))
            relay.retire()
            confirmRelease(relay, restored, request)
            assertClosed(first, udp)
        }
    }

    /** A remote packet may only enter via the port assigned by native translation. */
    private fun assertTunEcho(
        tun: ParcelFileDescriptor,
        installation: HostedServiceForwardingInstallation,
        relay: HostedPortRelay,
        udp: DatagramSocket,
    ) {
        val source = InetAddress.getByName("10.77.22.77").address
        val destination = installation.local.address
        val port = relay.bindings.single { it.protocol == HostedServiceProtocol.Udp }.port
        val payload = "tun-${installation.installationGeneration}".toByteArray()
        fun requestTo(address: ByteArray, targetPort: Int) = ByteBuffer.allocate(28 + payload.size).apply {
            // IPv4 header, then UDP. A zero UDP checksum is valid for IPv4 only.
            put(0x45).put(0).putShort(capacity().toShort()).putInt(0)
            put(64).put(17).putShort(0).put(source).put(address)
            var sum = (0 until 20 step 2).sumOf { getShort(it).toInt() and 0xffff }
            while (sum > 0xffff) sum = (sum and 0xffff) + (sum ushr 16)
            putShort(10, sum.inv().toShort())
            putShort(ENTRY_PORT.toShort()).putShort(targetPort.toShort())
            putShort((8 + payload.size).toShort()).putShort(0).put(payload)
        }.array()
        val descriptor = tun.fileDescriptor
        val direct = requestTo(installation.entrance.address, ENTRY_PORT)
        assertEquals(direct.size, Os.write(descriptor, direct, 0, direct.size))
        assertNoDatagram(udp, "The local entrance accepted a remote source without port translation")

        val request = requestTo(destination, port)
        assertEquals(request.size, Os.write(descriptor, request, 0, request.size))
        udp.soTimeout = TIMEOUT_MS
        val packet = DatagramPacket(ByteArray(256), 256)
        udp.receive(packet)
        assertArrayEquals(payload, packet.data.copyOf(packet.length))
        udp.send(packet)

        val poll = arrayOf(StructPollfd().apply { fd = descriptor; events = OsConstants.POLLIN.toShort() })
        val reply = ByteArray(1500)
        val deadline = SystemClock.elapsedRealtime() + TIMEOUT_MS
        while (SystemClock.elapsedRealtime() < deadline) {
            if (Os.poll(poll, 100) == 0) continue
            val length = Os.read(descriptor, reply, 0, reply.size)
            if (length < 28 || reply[0].toInt() != 0x45 || reply[9].toInt() != 17) continue
            val header = ByteBuffer.wrap(reply)
            if (header.getShort(20) != port.toShort() || header.getShort(22) != ENTRY_PORT.toShort()) continue
            assertArrayEquals(destination, reply.copyOfRange(12, 16))
            assertArrayEquals(source, reply.copyOfRange(16, 20))
            assertArrayEquals(payload, reply.copyOfRange(28, length))
            return
        }
        fail("No UDP reply on the installed TUN")
    }

    private fun activate(
        target: HostedServiceForwardingInstallation,
        relay: HostedPortRelay,
        state: HostedPortAttemptState,
    ): HostedServiceForwardingRequest {
        val request = HostedServiceForwardingRequest(
            HostedServiceForwardingOwnerId(), target.installationGeneration,
            target.configurationGeneration, target.authorizationGeneration, listOf(1, 2),
        )
        assertEquals(2, relay.bindings.size)
        for (binding in relay.bindings) {
            assertEquals(InetSocketAddress(target.local, binding.port), Os.getsockname(binding.borrowed.fileDescriptor))
        }
        assertTrue(relay.activate())
        state.observe(HostedServiceForwardingReceipt(
            request, HostedServiceApplicationState.Applied, HostedServiceCleanupState.None,
        ), false)
        assertEquals(2, state.observation().activeListeners)
        return request
    }

    private suspend fun confirmRelease(
        relay: HostedPortRelay,
        state: HostedPortAttemptState,
        request: HostedServiceForwardingRequest,
    ) {
        val borrowed = relay.bindings.map { it.borrowed.fileDescriptor }
        assertTrue(borrowed.all { it.valid() })
        val endpoints = borrowed.map { Os.getsockname(it) as InetSocketAddress }
        val withdrawn = HostedServiceForwardingReceipt(
            request, HostedServiceApplicationState.Disabled, HostedServiceCleanupState.Withdrawn,
        )
        state.observe(withdrawn, false)
        assertFalse(state.observation().retirementConfirmed)
        withTimeout(TIMEOUT_MS.toLong()) {
            while (!relay.tryRelease { true }) delay(10)
        }
        assertTrue(borrowed.none { it.valid() })
        // Closing just the duplicate loan would leave the original kernel listener bound.
        for ((binding, endpoint) in relay.bindings.zip(endpoints)) {
            val type = if (binding.protocol == HostedServiceProtocol.Tcp) OsConstants.SOCK_STREAM else OsConstants.SOCK_DGRAM
            val probe = Os.socket(OsConstants.AF_INET, type, 0)
            try {
                Os.bind(probe, endpoint.address, endpoint.port)
            } finally {
                Os.close(probe)
            }
        }
        state.observe(withdrawn, true)
        assertEquals(HostedPortControlState.Withdrawn, state.observation().state)
        assertTrue(state.observation().retirementConfirmed)
    }

    private fun assertEcho(address: Inet4Address, tcp: ServerSocket, udp: DatagramSocket) {
        val endpoint = InetSocketAddress(address, ENTRY_PORT)
        val payload = "echo-${address.hostAddress}".toByteArray()
        tcp.soTimeout = TIMEOUT_MS
        Socket().use { client ->
            client.soTimeout = TIMEOUT_MS
            client.bind(InetSocketAddress(first, 0))
            client.connect(endpoint, TIMEOUT_MS)
            client.getOutputStream().write(payload)
            tcp.accept().use { server ->
                server.soTimeout = TIMEOUT_MS
                val received = ByteArray(payload.size)
                DataInputStream(server.getInputStream()).readFully(received)
                assertArrayEquals(payload, received)
                server.getOutputStream().write(received)
                val reply = ByteArray(payload.size)
                DataInputStream(client.getInputStream()).readFully(reply)
                assertArrayEquals(payload, reply)
                server.shutdownOutput()
                assertEquals(-1, client.getInputStream().read())
                client.shutdownOutput()
                assertEquals(-1, server.getInputStream().read())
            }
        }
        udp.soTimeout = TIMEOUT_MS
        DatagramSocket(InetSocketAddress(first, 0)).use { client ->
            client.soTimeout = TIMEOUT_MS
            client.connect(endpoint)
            client.send(DatagramPacket(payload, payload.size, endpoint))
            val packet = DatagramPacket(ByteArray(256), 256)
            udp.receive(packet)
            assertArrayEquals(payload, packet.data.copyOf(packet.length))
            udp.send(packet)
            val reply = DatagramPacket(ByteArray(256), 256)
            client.receive(reply)
            assertArrayEquals(payload, reply.data.copyOf(reply.length))
        }
    }

    private fun assertClosed(address: Inet4Address, udp: DatagramSocket) {
        val endpoint = InetSocketAddress(address, ENTRY_PORT)
        Socket().use { client ->
            client.bind(InetSocketAddress(first, 0))
            try {
                client.connect(endpoint, TIMEOUT_MS)
                fail("Unexpected TCP listener on $endpoint")
            } catch (_: ConnectException) {
                // A local closed port refuses connections.
            }
        }
        DatagramSocket(InetSocketAddress(first, 0)).use { client ->
            client.send(DatagramPacket(byteArrayOf(1), 1, endpoint))
            assertNoDatagram(udp, "Unexpected UDP forwarding from $endpoint")
        }
    }

    private fun assertNoDatagram(udp: DatagramSocket, reason: String) {
        udp.soTimeout = 400
        try {
            udp.receive(DatagramPacket(ByteArray(256), 256))
            fail(reason)
        } catch (_: SocketTimeoutException) {
            // Verify absence at the target, not just absence of a reply.
        }
    }
}
