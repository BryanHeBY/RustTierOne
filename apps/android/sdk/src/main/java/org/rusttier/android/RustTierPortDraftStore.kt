package org.rusttier.android

import java.io.File
import java.io.IOException
import java.io.FileNotFoundException
import java.net.InetAddress

enum class MappedTransport { TCP, UDP }

data class PortMappingDraft(
    val transport: MappedTransport,
    val entry: IntRange,
    val service: IntRange,
    val targetAddress: String? = null,
) {
    val entryText: String get() = format(entry)
    val serviceText: String get() = format(service)

    internal val isValid: Boolean
        get() = validRange(entry) && validRange(service) && entry.last - entry.first == service.last - service.first &&
            (targetAddress == null || parseTarget(targetAddress)?.hostAddress == targetAddress)

    fun conflictsWith(other: PortMappingDraft): Boolean =
        transport == other.transport && entry.first <= other.entry.last && other.entry.first <= entry.last

    companion object {
        /** An empty target in a new or explicitly saved rule uses this device. */
        const val DEFAULT_EDITOR_TARGET = "127.0.0.1"

        fun validateEditorInput(transport: MappedTransport, entry: String, service: String, target: String): PortMappingDraft? =
            validate(transport, entry, service, target.ifBlank { DEFAULT_EDITOR_TARGET })

        private const val maximumRangeSize = 16
        private val pattern = Regex("[0-9]{1,5}(-[0-9]{1,5})?")
        private val reservedDebugPorts = setOf(5037, 5554, 5555)

        fun validate(transport: MappedTransport, entry: String, service: String, target: String? = null): PortMappingDraft? {
            val source = parse(entry) ?: return null
            val ports = parse(service) ?: return null
            val address = if (target == null) null else parseTarget(target.trim())?.hostAddress ?: return null
            return PortMappingDraft(transport, source, ports, address).takeIf { it.isValid }
        }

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

/** Local editor drafts. This file contains no runtime state or authorization. */
class RustTierPortDraftStore(private val file: File) {
    fun load(): PortDraftSnapshot = try {
        file.inputStream().bufferedReader(Charsets.UTF_8).use { reader ->
            val header = reader.readLine()
            val format = header?.substringBefore('\t')
            val generation = if (header == "v1") 1L else header?.split('\t')
                ?.takeIf { it.size == if (format == "v4") 3 else 2 }
                ?.takeIf { format in setOf("v2", "v3", "v4") }?.get(1)?.toLongOrNull()?.takeIf { it >= 1 }
                ?: throw IOException("Invalid port draft format")
            val sources = if (format == "v4") {
                PortSourceSubnets.parse(header.substringAfterLast('\t'))
                    ?: throw IOException("Invalid saved forwarding source list")
            } else PortSourceSubnets.AllAuthorized
            val drafts = reader.lineSequence().map { line ->
                val fields = line.split('\t')
                if (fields.size != if (format == "v3" || format == "v4") 4 else 3) throw IOException("Invalid port draft record")
                val transport = MappedTransport.entries.find { it.name == fields[0] }
                    ?: throw IOException("Invalid port draft transport")
                val target = fields.getOrNull(3)?.ifEmpty { null }
                PortMappingDraft.validate(transport, fields[1], fields[2], target)
                    ?: throw IOException("Invalid saved port draft")
            }.toList()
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

    @Synchronized
    fun save(expected: PortDraftSnapshot, drafts: List<PortMappingDraft>, sourceText: String): PortDraftSaveResult {
        val sources = PortSourceSubnets.parse(sourceText) ?: return PortDraftSaveResult.Invalid
        if (drafts.any { !it.isValid }) return PortDraftSaveResult.Invalid
        if (hasConflict(drafts)) return PortDraftSaveResult.Conflict
        if (load() != expected || expected.generation == Long.MAX_VALUE) return PortDraftSaveResult.Changed
        val saved = PortDraftSnapshot(expected.generation + 1, drafts.toList(), sources)
        val destination = file.absoluteFile
        val temporary = File.createTempFile("rusttier-port-drafts-", ".tmp", destination.parentFile)
        try {
            temporary.outputStream().use { stream ->
                val writer = stream.bufferedWriter()
                writer.appendLine("v4\t${saved.generation}\t${saved.sources.text}")
                drafts.forEach {
                    writer.appendLine("${it.transport.name}\t${it.entryText}\t${it.serviceText}\t${it.targetAddress.orEmpty()}")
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

    private fun hasConflict(drafts: List<PortMappingDraft>) =
        drafts.sortedWith(compareBy({ it.transport }, { it.entry.first })).zipWithNext()
            .any { (first, second) -> first.conflictsWith(second) }

    companion object {
        /** Each host supplies its existing app-private, no-backup directory. */
        fun inStorage(directory: File) = RustTierPortDraftStore(File(directory, "rusttier-port-drafts"))
    }
}
