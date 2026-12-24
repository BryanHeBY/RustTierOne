package org.rusttier.android

/**
 * A prepared socket may still fail native setup. Only the matching synchronous
 * completion publishes it to Moon DNS and socket protection. A failed attempt
 * can retry the same candidate ID without invalidating the live generation.
 */
internal class WireGeneration<T> {
    class Binding<T>(val id: Long, val network: T)
    private var candidate: Binding<T>? = null
    private var revoked = false
    @Volatile private var current: Binding<T>? = null

    fun get(): Binding<T>? = current

    @Synchronized
    fun prepare(id: Long, network: T): Boolean {
        if (revoked || id <= (current?.id ?: 0L)) return false
        candidate = Binding(id, network)
        return true
    }

    @Synchronized
    fun finish(id: Long, commit: Boolean, publish: (T) -> Boolean): Boolean {
        val next = candidate?.takeIf { it.id == id } ?: return false
        candidate = null
        if (!commit) return true
        if (revoked || !publish(next.network)) return false
        current = next
        return true
    }

    @Synchronized
    fun revoke() {
        revoked = true
        current = null
        candidate = null
    }
}
