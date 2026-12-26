package org.rusttier.android

import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.io.RandomAccessFile
import java.net.InetAddress

enum class MappedTransport {
    TCP,
    UDP,
    BOTH;

    fun includesTcp(): Boolean = this == TCP || this == BOTH
    fun includesUdp(): Boolean = this == UDP || this == BOTH

    fun overlaps(other: MappedTransport): Boolean =
        (includesTcp() && other.includesTcp()) || (includesUdp() && other.includesUdp())

    fun expand(): List<MappedTransport> = when (this) {
        TCP -> listOf(TCP)
        UDP -> listOf(UDP)
        BOTH -> listOf(TCP, UDP)
    }
}

data class PortMappingDraft(
    val transport: MappedTransport,
    val entry: IntRange,
    val service: IntRange,
    val targetAddress: String? = null,
    val enabled: Boolean = true,
    val label: String = "",
) {
    val entryText: String get() = format(entry)
    val serviceText: String get() = format(service)

    internal val isValid: Boolean
        get() = validRange(entry) && validRange(service) && entry.last - entry.first == service.last - service.first &&
            (targetAddress == null || parseTarget(targetAddress)?.hostAddress == targetAddress) &&
            isValidLabel(label)

    fun conflictsWith(other: PortMappingDraft): Boolean =
        transport.overlaps(other.transport) && entry.first <= other.entry.last && other.entry.first <= entry.last

    fun expandTransports(): List<PortMappingDraft> =
        transport.expand().map { single -> copy(transport = single) }

    companion object {
        /** An empty target in a new or explicitly saved rule uses this device. */
        const val DEFAULT_EDITOR_TARGET = "127.0.0.1"
        const val MAX_RULES = 32
        const val MAX_TOTAL_PORTS = 128
        const val MAX_LABEL_LEN = 64

        fun validateEditorInput(
            transport: MappedTransport,
            entry: String,
            service: String,
            target: String,
            enabled: Boolean = true,
            label: String = "",
        ): PortMappingDraft? =
            validate(transport, entry, service, target.ifBlank { DEFAULT_EDITOR_TARGET }, enabled, label)

        private const val maximumRangeSize = 16
        private val pattern = Regex("[0-9]{1,5}(-[0-9]{1,5})?")
        private val reservedDebugPorts = setOf(5037, 5554, 5555)

        fun validate(
            transport: MappedTransport,
            entry: String,
            service: String,
            target: String? = null,
            enabled: Boolean = true,
            label: String = "",
        ): PortMappingDraft? {
            val source = parse(entry) ?: return null
            val ports = parse(service) ?: return null
            val address = if (target == null) null else parseTarget(target.trim())?.hostAddress ?: return null
            val normalizedLabel = label.trim()
            if (!isValidLabel(normalizedLabel)) return null
            return PortMappingDraft(transport, source, ports, address, enabled, normalizedLabel).takeIf { it.isValid }
        }

        internal fun isValidLabel(label: String): Boolean =
            label.length <= MAX_LABEL_LEN && label.none(Char::isISOControl)

        internal fun parseTarget(value: String): InetAddress? = HostedPrefix.numericAddress(value)?.takeIf {
            !it.isAnyLocalAddress && !it.isMulticastAddress && (!it.isLinkLocalAddress || it.address.size == 4) &&
                !it.address.all { byte -> byte == (-1).toByte() }
        }

        private fun parse(input: String): IntRange? {
            val text = input.trim()
            if (!pattern.matches(text)) return null
            return text.substringBefore('-').toInt()..text.substringAfter('-').toInt()
        }

        private fun validRange(range: IntRange) =
            range.first in 1..65535 && range.last in range.first..65535 &&
                range.last - range.first < maximumRangeSize && reservedDebugPorts.none(range::contains)

        private fun format(range: IntRange) =
            if (range.first == range.last) range.first.toString() else "${range.first}-${range.last}"
    }
}

data class PortDraftSnapshot @JvmOverloads constructor(
    val generation: Long,
    val rules: List<PortMappingDraft>,
    val sources: PortSourceSubnets = PortSourceSubnets.AllAuthorized,
)

sealed interface PortDraftSaveResult {
    data class Saved(val snapshot: PortDraftSnapshot) : PortDraftSaveResult
    data object Invalid : PortDraftSaveResult
    data object Conflict : PortDraftSaveResult
    data object Changed : PortDraftSaveResult
}

/**
 * Optional host restrictions on the final destination. The callback runs on
 * packet threads as well as during editing. It must read a nonblocking snapshot,
 * never consult a resolver, and return false when its installation is unknown.
 * Supply the same policy in each process that opens this store.
 */
fun interface HostedPortTargetPolicy {
    fun allows(rule: PortMappingDraft): Boolean

    companion object {
        val General = HostedPortTargetPolicy { true }

        /** A narrow policy for hosts exposing only selected services on their TUN. */
        fun tunOnly(
            currentAddress: () -> java.net.Inet4Address?,
            allowed: (MappedTransport, Int) -> Boolean,
        ) = HostedPortTargetPolicy { rule ->
            val local = currentAddress()
            local != null && !local.isLoopbackAddress && !local.isAnyLocalAddress &&
                local.hostAddress == rule.targetAddress && rule.service.all { port ->
                    port != 5037 && port != 5554 && port != 5555 && allowed(rule.transport, port)
                }
        }
    }
}

/** Local editor drafts stored in the v1 TSV schema. Contains no runtime state or authorization. */
class RustTierPortDraftStore @JvmOverloads constructor(
    private val file: File,
    private val policy: HostedPortTargetPolicy = HostedPortTargetPolicy.General,
) {
    // Saved rules remain inspectable when the host narrows policy. Reject
    // activation and updates until the rules meet current restrictions.
    internal fun permits(expanded: List<PortMappingDraft>): Boolean =
        policy === HostedPortTargetPolicy.General ||
            runCatching { expanded.all(policy::allows) }.getOrDefault(false)

    fun load(): PortDraftSnapshot = try {
        file.inputStream().bufferedReader(Charsets.UTF_8).use { reader ->
            val header = reader.readLine() ?: throw IOException("Missing port draft header")
            val headerParts = header.split('\t')
            if (headerParts.size != 3 || headerParts[0] != FORMAT_VERSION) {
                throw IOException("Invalid port draft format")
            }
            val generation = headerParts[1].toLongOrNull()?.takeIf { it >= 1 }
                ?: throw IOException("Invalid port draft generation")
            val sources = PortSourceSubnets.parse(headerParts[2])
                ?: throw IOException("Invalid saved forwarding source list")
            val drafts = reader.lineSequence().map { line ->
                val fields = line.split('\t')
                if (fields.size != 6) throw IOException("Invalid port draft record")
                val transport = MappedTransport.entries.find { it.name == fields[0] }
                    ?: throw IOException("Invalid port draft transport")
                val target = fields[3].ifEmpty { null }
                val enabled = when (fields[4]) {
                    "1" -> true
                    "0" -> false
                    else -> throw IOException("Invalid port draft enabled flag")
                }
                val label = fields[5]
                PortMappingDraft.validate(transport, fields[1], fields[2], target, enabled, label)
                    ?: throw IOException("Invalid saved port draft")
            }.toList()
            if (!withinLimits(drafts)) throw IOException("Saved port drafts exceed limits")
            if (hasConflict(drafts)) throw IOException("Overlapping saved port drafts")
            PortDraftSnapshot(generation, drafts, sources)
        }
    } catch (missing: FileNotFoundException) {
        val parent = file.absoluteFile.parentFile
        if (file.exists() || parent == null || !parent.isDirectory || !parent.canRead()) throw missing
        PortDraftSnapshot(0, emptyList())
    }

    fun save(expected: PortDraftSnapshot, drafts: List<PortMappingDraft>): PortDraftSaveResult =
        save(expected, drafts, expected.sources.text)

    fun save(expected: PortDraftSnapshot, drafts: List<PortMappingDraft>, sourceText: String): PortDraftSaveResult =
        synchronized(writes) {
            // Separate store objects and the VPN process must share the same
            // compare-and-replace lock. Never lock the renamed data inode.
            RandomAccessFile(File(file.absolutePath + ".lock"), "rw").use { lock ->
                lock.channel.lock().use { saveLocked(expected, drafts, sourceText) }
            }
        }

    private fun saveLocked(expected: PortDraftSnapshot, drafts: List<PortMappingDraft>, sourceText: String): PortDraftSaveResult {
        val sources = PortSourceSubnets.parse(sourceText) ?: return PortDraftSaveResult.Invalid
        val normalized = drafts.map { draft -> draft.copy(label = draft.label.trim()) }
        if (normalized.any { !it.isValid } || !withinLimits(normalized)) return PortDraftSaveResult.Invalid
        if (!permits(normalized.filter(PortMappingDraft::enabled).flatMap(PortMappingDraft::expandTransports)))
            return PortDraftSaveResult.Invalid
        if (hasConflict(normalized)) return PortDraftSaveResult.Conflict
        if (load() != expected || expected.generation == Long.MAX_VALUE) return PortDraftSaveResult.Changed
        val saved = PortDraftSnapshot(expected.generation + 1, normalized, sources)
        val destination = file.absoluteFile
        val temporary = File.createTempFile("rusttier-port-drafts-", ".tmp", destination.parentFile)
        try {
            temporary.outputStream().use { stream ->
                val writer = stream.bufferedWriter()
                writer.appendLine("$FORMAT_VERSION\t${saved.generation}\t${saved.sources.text}")
                normalized.forEach {
                    writer.appendLine(
                        "${it.transport.name}\t${it.entryText}\t${it.serviceText}\t" +
                            "${it.targetAddress.orEmpty()}\t${if (it.enabled) "1" else "0"}\t${it.label}",
                    )
                }
                writer.flush()
                stream.fd.sync()
            }
            if (!temporary.renameTo(destination)) throw IOException("Could not save port drafts")
            return PortDraftSaveResult.Saved(saved)
        } finally {
            temporary.delete()
        }
    }

    private fun withinLimits(drafts: List<PortMappingDraft>): Boolean {
        if (drafts.size > PortMappingDraft.MAX_RULES) return false
        val expanded = drafts.flatMap(PortMappingDraft::expandTransports)
        if (expanded.size > PortMappingDraft.MAX_RULES) return false
        val totalPorts = expanded.sumOf { it.entry.last - it.entry.first + 1 }
        return totalPorts <= PortMappingDraft.MAX_TOTAL_PORTS
    }

    private fun hasConflict(drafts: List<PortMappingDraft>): Boolean =
        drafts.flatMap(PortMappingDraft::expandTransports)
            .sortedWith(compareBy({ it.transport }, { it.entry.first }))
            .zipWithNext()
            .any { (first, second) -> first.conflictsWith(second) }

    companion object {
        private val writes = Any()
        internal const val FORMAT_VERSION = "v1"

        /** Each host supplies its existing app-private, no-backup directory. */
        @JvmOverloads
        fun inStorage(
            directory: File, policy: HostedPortTargetPolicy = HostedPortTargetPolicy.General,
        ) = RustTierPortDraftStore(File(directory, "rusttier-port-drafts"), policy)
    }
}
