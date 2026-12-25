package org.rusttier.android

import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.io.RandomAccessFile

/**
 * Persists the user's explicit start-on-boot preference together with the last
 * user-confirmed hosted network ID and route revision/digest.
 *
 * Uses the same v1 atomic file-locked TSV convention as [HostedPortPreferenceStore]
 * so missing, corrupt, or unreadable records always fail closed (disabled).
 */
class HostedBootAutoConnectStore(private val file: File) {
    data class Target(
        val networkId: String,
        val confirmedRouteRevision: Long,
        val confirmedRouteDigest: String,
    )

    enum class Issue { Corrupt, Unavailable, RevisionExhausted }

    @ConsistentCopyVisibility
    data class Snapshot internal constructor(
        val revision: Long,
        val enabled: Boolean,
        val target: Target?,
        val issue: Issue? = null,
    )

    sealed interface WriteResult {
        data class Saved(val snapshot: Snapshot) : WriteResult
        data class Changed(val current: Snapshot) : WriteResult
        data object InvalidTarget : WriteResult
        data class Failed(val issue: Issue) : WriteResult
    }

    /** Missing and unreadable files both keep auto-connect disabled. Only the latter sets [Snapshot.issue]. */
    fun load(): Snapshot {
        val destination = file.absoluteFile
        return try {
            destination.inputStream().buffered().use { input ->
                val bytes = ByteArray(maximumRecordBytes)
                var size = 0
                while (size < bytes.size) {
                    val count = input.read(bytes, size, bytes.size - size)
                    if (count < 0) break
                    size += count
                }
                if (size == bytes.size) return disabled(Issue.Corrupt)
                decode(String(bytes, 0, size, Charsets.UTF_8)) ?: disabled(Issue.Corrupt)
            }
        } catch (_: FileNotFoundException) {
            if (isMissing(destination)) disabled() else disabled(Issue.Unavailable)
        } catch (_: IOException) {
            disabled(Issue.Unavailable)
        } catch (_: SecurityException) {
            disabled(Issue.Unavailable)
        }
    }

    /** Record the latest confirmed route target while preserving the current enabled choice. */
    fun recordConfirmedTarget(
        expected: Snapshot,
        networkId: String,
        routeRevision: Long,
        routeDigest: String,
    ): WriteResult {
        val target = validateTarget(networkId, routeRevision, routeDigest) ?: return WriteResult.InvalidTarget
        return save(expected, enabled = expected.enabled, target = target)
    }

    /** Enable start-on-boot for an explicitly confirmed target. */
    fun enable(
        expected: Snapshot,
        networkId: String,
        routeRevision: Long,
        routeDigest: String,
    ): WriteResult {
        val target = validateTarget(networkId, routeRevision, routeDigest) ?: return WriteResult.InvalidTarget
        return save(expected, enabled = true, target = target)
    }

    /** Toggle start-on-boot using the stored confirmed target (enabling fails if no target is saved). */
    fun setEnabled(expected: Snapshot, enabled: Boolean): WriteResult {
        if (enabled && expected.target == null) return WriteResult.InvalidTarget
        return save(expected, enabled = enabled, target = expected.target)
    }

    /** Disable start-on-boot while retaining the last confirmed target for quick re-enabling. */
    fun disable(expected: Snapshot): WriteResult =
        save(expected, enabled = false, target = expected.target)

    /** Disable start-on-boot and forget the saved confirmed target. */
    fun clearTarget(expected: Snapshot): WriteResult =
        save(expected, enabled = false, target = null)

    private fun save(expected: Snapshot, enabled: Boolean, target: Target?): WriteResult = synchronized(writes) {
        val destination = file.absoluteFile
        val directory = destination.parentFile ?: return WriteResult.Failed(Issue.Unavailable)
        try {
            if (!directory.isDirectory && !directory.mkdirs()) return WriteResult.Failed(Issue.Unavailable)
            RandomAccessFile(File(directory, "${destination.name}.lock"), "rw").use { lock ->
                lock.channel.lock().use {
                    val current = load()
                    current.issue?.let { return WriteResult.Failed(it) }
                    if (current != expected) return WriteResult.Changed(current)
                    val resolvedTarget = target
                    if (enabled && resolvedTarget == null) return WriteResult.InvalidTarget
                    if (current.enabled == enabled && current.target == resolvedTarget) {
                        return WriteResult.Saved(current)
                    }
                    if (current.revision == Long.MAX_VALUE) return WriteResult.Failed(Issue.RevisionExhausted)

                    val updated = Snapshot(current.revision + 1, enabled, resolvedTarget)
                    val encoded = encode(updated).toByteArray(Charsets.UTF_8)
                    if (encoded.size >= maximumRecordBytes) return WriteResult.InvalidTarget
                    val temporary = File.createTempFile("rusttier-boot-autoconnect-", ".tmp", directory)
                    try {
                        temporary.outputStream().use { stream ->
                            stream.write(encoded)
                            stream.fd.sync()
                        }
                        if (!temporary.renameTo(destination)) return WriteResult.Failed(Issue.Unavailable)
                        WriteResult.Saved(updated)
                    } finally {
                        temporary.delete()
                    }
                }
            }
        } catch (_: IOException) {
            WriteResult.Failed(Issue.Unavailable)
        } catch (_: SecurityException) {
            WriteResult.Failed(Issue.Unavailable)
        }
    }

    private fun encode(snapshot: Snapshot): String {
        val flag = if (snapshot.enabled) "on" else "off"
        val target = snapshot.target
            ?: return "$FORMAT_VERSION\t${snapshot.revision}\t$flag\t\t0\t\n"
        return "$FORMAT_VERSION\t${snapshot.revision}\t$flag\t${target.networkId}\t" +
            "${target.confirmedRouteRevision}\t${target.confirmedRouteDigest}\n"
    }

    private fun decode(record: String): Snapshot? {
        if (!record.endsWith('\n') || '\n' in record.dropLast(1)) return null
        val fields = record.dropLast(1).split('\t')
        if (fields.size != 6 || fields[0] != FORMAT_VERSION) return null
        val revision = fields[1].toLongOrNull()?.takeIf { it > 0 && it.toString() == fields[1] } ?: return null
        val enabled = when (fields[2]) {
            "on" -> true
            "off" -> false
            else -> return null
        }
        val target = if (fields[3].isEmpty() && fields[4] == "0" && fields[5].isEmpty()) {
            null
        } else {
            val routeRevision = fields[4].toLongOrNull()?.takeIf { it > 0 && it.toString() == fields[4] }
                ?: return null
            validateTarget(fields[3], routeRevision, fields[5]) ?: return null
        }
        if (enabled && target == null) return null
        return Snapshot(revision, enabled, target)
    }

    private fun validateTarget(networkId: String, routeRevision: Long, routeDigest: String): Target? {
        val normalizedId = networkId.trim().lowercase()
        if (!networkPattern.matches(normalizedId) || normalizedId.all { it == '0' }) return null
        if (routeRevision <= 0) return null
        val digest = routeDigest.trim()
        if (digest.length !in 1..maxDigestLen || digest.any { it.code !in 0x21..0x7e }) return null
        return Target(normalizedId, routeRevision, digest)
    }

    private fun isMissing(destination: File): Boolean = try {
        val parent = destination.parentFile
        !destination.exists() && parent != null && parent.isDirectory && parent.canRead()
    } catch (_: SecurityException) {
        false
    }

    private fun disabled(issue: Issue? = null) = Snapshot(0L, false, null, issue)

    companion object {
        internal const val FORMAT_VERSION = "v1"
        private const val maximumRecordBytes = 512
        private const val maxDigestLen = 128
        private val networkPattern = Regex("[0-9a-f]{16}")
        private val writes = Any()

        fun inStorage(directory: File) =
            HostedBootAutoConnectStore(File(directory, "rusttier-boot-autoconnect"))
    }
}
