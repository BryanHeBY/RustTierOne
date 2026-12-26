@file:Suppress("UNUSED_PARAMETER")

package android.net

import java.net.DatagramSocket
import java.net.Socket

class Network {
    fun bindSocket(socket: Socket): Unit = error("No network I/O in control tests")
    fun bindSocket(socket: DatagramSocket): Unit = error("No network I/O in control tests")
}

class VpnService {
    val isLockdownEnabled = false
    fun protect(socket: Socket): Boolean = error("No network I/O in control tests")
    fun protect(socket: DatagramSocket): Boolean = error("No network I/O in control tests")
}
