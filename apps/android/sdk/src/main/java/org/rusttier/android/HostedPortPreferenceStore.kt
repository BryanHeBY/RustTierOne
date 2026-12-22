package org.rusttier.android

import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.io.RandomAccessFile

/**
 * The user's last explicit forwarding preference. This never records a lease,
 * starts a relay, or proves that a selected network is still authorized.
 *
 * The host supplies its existing private no-backup directory. Port drafts
 * retain their separate file and generation, even when this switch is off.
 */
class HostedPortPreferenceStore(private val file: File) {
    @ConsistentCopyVisibility
    data class Desired internal constructor(
        val network: Long,
        val configurationGeneration: Long,
        val entrance: String?,
    ) {
        /** Compare raw signed network bits and the exact saved rules generation. */
        fun matches(network: Long, configurationGeneration: Long): Boolean =
            this.network == network && this.configurationGeneration == configurationGeneration
    }

    enum class Issue { Corrupt, Unavailable, RevisionExhausted }

    @ConsistentCopyVisibility
    data class Snapshot internal constructor(
        val revision: Long,
        val desired: Desired?,
        val issue: Issue? = null,
    )

    sealed interface WriteResult {
        data class Saved(val snapshot: Snapshot) : WriteResult
        data class Changed(val current: Snapshot) : WriteResult
        data object InvalidSelection : WriteResult
        data class Failed(val issue: Issue) : WriteResult
    }

    /** Missing and unreadable files both leave forwarding off. Only the latter carries an issue. */
    fun load(): Snapshot {
        val destination = file.absoluteFile
        return try {
            destination.inputStream().buffered().use { input ->
                // The record has a fixed upper bound. A partial write, an unknown
                // format or any trailing data cannot turn forwarding on.
                val bytes = ByteArray(maximumRecordBytes)
                var size = 0
                while (size < bytes.size) {
                    val count = input.read(bytes, size, bytes.size - size)
                    if (count < 0) break
                    size += count
                }
                if (size == bytes.size) return off(Issue.Corrupt)
                decode(String(bytes, 0, size, Charsets.UTF_8)) ?: off(Issue.Corrupt)
            }
        } catch (_: FileNotFoundException) {
            if (isMissing(destination)) off() else off(Issue.Unavailable)
        } catch (_: IOException) {
            off(Issue.Unavailable)
        } catch (_: SecurityException) {
            off(Issue.Unavailable)
        }
    }

    /** The caller still needs the current RT owner to validate entrance and generation before applying. */
    fun enable(
        expected: Snapshot,
        network: Long,
        configurationGeneration: Long,
        entrance: String? = null,
    ): WriteResult = selection(network, configurationGeneration, entrance)?.let {
        save(expected, it)
    } ?: WriteResult.InvalidSelection

    /** Clear intent only; actual shutdown must fence and await the separate runtime receipt. */
    fun disable(expected: Snapshot): WriteResult = save(expected, null)

    private fun save(expected: Snapshot, desired: Desired?): WriteResult = synchronized(writes) {
        val destination = file.absoluteFile
        val directory = destination.parentFile ?: return WriteResult.Failed(Issue.Unavailable)
        try {
            // The in-process guard avoids overlapping JVM locks. The file lock
            // serializes the compare-and-replace across host and VPN processes.
            RandomAccessFile(File(directory, "${destination.name}.lock"), "rw").use { lock ->
                lock.channel.lock().use {
                    val current = load()
                    current.issue?.let { return WriteResult.Failed(it) }
                    if (current != expected) return WriteResult.Changed(current)
                    if (current.desired == desired) return WriteResult.Saved(current)
                    if (current.revision == Long.MAX_VALUE) return WriteResult.Failed(Issue.RevisionExhausted)

                    val updated = Snapshot(current.revision + 1, desired)
                    val temporary = File.createTempFile("rusttier-port-preference-", ".tmp", directory)
                    try {
                        temporary.outputStream().use { stream ->
                            stream.write(encode(updated).toByteArray(Charsets.UTF_8))
                            stream.fd.sync()
                        }
                        // Same-directory rename leaves readers with a complete
                        // old or new record, including across process restart.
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
        val selected = snapshot.desired ?: return "v1\t${snapshot.revision}\toff\n"
        val network = selected.network.toULong().toString(16).padStart(16, '0')
        return "v1\t${snapshot.revision}\ton\t$network\t${selected.configurationGeneration}\t${selected.entrance.orEmpty()}\n"
    }

    private fun decode(record: String): Snapshot? {
        if (!record.endsWith('\n') || '\n' in record.dropLast(1)) return null
        val fields = record.dropLast(1).split('\t')
        if (fields.size < 3 || fields[0] != "v1") return null
        val revision = fields[1].toLongOrNull()?.takeIf { it > 0 && it.toString() == fields[1] } ?: return null
        if (fields.size == 3 && fields[2] == "off") return Snapshot(revision, null)
        if (fields.size != 6 || fields[2] != "on") return null
        val network = fields[3].takeIf(networkRecord::matches)?.toULongOrNull(16)?.toLong() ?: return null
        val generation = fields[4].toLongOrNull()?.takeIf { it.toString() == fields[4] } ?: return null
        val selected = selection(network, generation, fields[5].ifEmpty { null }) ?: return null
        return Snapshot(revision, selected)
    }

    private fun selection(network: Long, generation: Long, entrance: String?): Desired? {
        if (network.ushr(24) == 0L || generation <= 0) return null
        if (entrance != null) {
            val parts = entrance.split('.')
            if (parts.size != 4) return null
            val octets = parts.map { part ->
                part.toIntOrNull()?.takeIf { it in 0..255 && it.toString() == part } ?: return null
            }
            if (octets.all { it == 0 } || octets.all { it == 255 } || octets.first() in 224..239) return null
        }
        return Desired(network, generation, entrance)
    }

    private fun isMissing(destination: File): Boolean = try {
        val parent = destination.parentFile
        !destination.exists() && parent != null && parent.isDirectory && parent.canRead()
    } catch (_: SecurityException) {
        false
    }

    private fun off(issue: Issue? = null) = Snapshot(0L, null, issue)

    companion object {
        private const val maximumRecordBytes = 128
        private val networkRecord = Regex("[0-9a-f]{16}")
        private val writes = Any()

        fun inStorage(directory: File) = HostedPortPreferenceStore(File(directory, "rusttier-port-preference"))
    }
}
