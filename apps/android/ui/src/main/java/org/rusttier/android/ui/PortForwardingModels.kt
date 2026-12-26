// Pure-Kotlin port-forwarding models and validation shared across daemon and hosted backends.
package org.rusttier.android.ui

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

enum class PortForwardProtocol(val key: String) {
    Tcp("tcp"),
    Udp("udp"),
    Both("both");

    fun includesTcp(): Boolean = this == Tcp || this == Both
    fun includesUdp(): Boolean = this == Udp || this == Both

    fun overlaps(other: PortForwardProtocol): Boolean =
        (includesTcp() && other.includesTcp()) || (includesUdp() && other.includesUdp())

    fun expandedCount(): Int = if (this == Both) 2 else 1

    companion object {
        fun fromKey(raw: String?): PortForwardProtocol? =
            entries.firstOrNull { it.key == raw?.trim()?.lowercase() }
    }
}

enum class PortForwardPhase {
    Off,
    Waiting,
    Applying,
    Active,
    Stopping,
    NeedsReapply,
    Unavailable,
}

data class PortForwardCapabilities(
    val allowedProtocols: Set<PortForwardProtocol> = setOf(
        PortForwardProtocol.Tcp,
        PortForwardProtocol.Udp,
        PortForwardProtocol.Both,
    ),
    val supportsPerRuleToggle: Boolean = true,
    val supportsRuleLabels: Boolean = true,
    val forbidsDebugPorts: Boolean = false,
    val supportsIpv6Sources: Boolean = true,
    val requiresRulesToEnable: Boolean = false,
    val supportsEntranceSelection: Boolean = false,
    val hostedScopeNotice: Boolean = false,
)

data class PortForwardRule(
    val protocol: PortForwardProtocol = PortForwardProtocol.Tcp,
    val listenPort: Int,
    val listenPortEnd: Int? = null,
    val targetAddress: String = DEFAULT_TARGET_ADDRESS,
    val targetPort: Int,
    val enabled: Boolean = true,
    val label: String = "",
) {
    val effectiveListenEnd: Int get() = listenPortEnd ?: listenPort
    val portCount: Int get() = (effectiveListenEnd - listenPort).coerceAtLeast(0) + 1
    val expandedPortCount: Int get() = portCount * protocol.expandedCount()
    val targetPortEnd: Int get() = targetPort + (effectiveListenEnd - listenPort).coerceAtLeast(0)

    fun listenDisplay(): String =
        if (effectiveListenEnd == listenPort) listenPort.toString()
        else "$listenPort-$effectiveListenEnd"

    fun targetDisplay(): String {
        val host = if (':' in targetAddress && !targetAddress.startsWith('[')) {
            "[$targetAddress]"
        } else {
            targetAddress
        }
        return if (effectiveListenEnd == listenPort) "$host:$targetPort"
        else "$host:$targetPort-$targetPortEnd"
    }

    fun conflictsWith(other: PortForwardRule): Boolean =
        protocol.overlaps(other.protocol) &&
            listenPort <= other.effectiveListenEnd &&
            other.listenPort <= effectiveListenEnd

    fun normalized(): PortForwardRule {
        val trimmedLabel = label.trim()
        val end = effectiveListenEnd
        return copy(
            listenPortEnd = end.takeIf { it != listenPort },
            targetAddress = targetAddress.trim(),
            label = trimmedLabel,
        )
    }

    companion object {
        const val DEFAULT_TARGET_ADDRESS = "127.0.0.1"
    }
}

data class PortForwardConfig(
    val enabled: Boolean = false,
    val allowedSources: List<String> = emptyList(),
    val rules: List<PortForwardRule> = emptyList(),
    val entranceAddress: String? = null,
    // Local concurrency metadata travels with edits and is never serialized as a rule.
    val etag: String? = null,
    val connectionGeneration: Long? = null,
    val ownerNetwork: String? = null,
)

/** Listeners are unique by protocol and port range. Retain both the original
 * rule and its complete revision, so a reorder or ABA edit must be reloaded. */
internal class PortRuleEdit(config: PortForwardConfig, private val index: Int?) {
    private val snapshot = config.copy(rules = config.rules.toList(), allowedSources = config.allowedSources.toList())
    val original = index?.let(snapshot.rules::get)

    fun applyTo(current: PortForwardConfig, replacement: PortForwardRule?): PortForwardConfig? {
        if (current != snapshot) return null
        val updated = snapshot.rules.toMutableList()
        when {
            index == null -> updated.add(replacement ?: return null)
            replacement == null -> updated.removeAt(index)
            else -> updated[index] = replacement
        }
        return snapshot.copy(rules = updated)
    }
}

data class PortForwardBoundEndpoint(
    val interfaceName: String,
    val address: String,
)

data class PortForwardActiveStatus(
    val active: Boolean = false,
    val activeListeners: Int = 0,
    val boundEndpoints: List<PortForwardBoundEndpoint> = emptyList(),
    val ruleErrors: List<String> = emptyList(),
    val warnings: List<String> = emptyList(),
    val lastError: String? = null,
    val phase: PortForwardPhase? = null,
    val statusDetail: String? = null,
)

data class PortForwardSummary(
    val config: PortForwardConfig = PortForwardConfig(),
    val supported: Boolean = true,
    val active: PortForwardActiveStatus = PortForwardActiveStatus(),
    val lastError: String? = null,
    val capabilities: PortForwardCapabilities = PortForwardCapabilities(),
    val availableEntrances: List<String> = emptyList(),
) {
    val effectivePhase: PortForwardPhase
        get() = active.phase ?: when {
            !supported -> PortForwardPhase.Unavailable
            config.enabled && active.activeListeners > 0 -> PortForwardPhase.Active
            config.enabled -> PortForwardPhase.Waiting
            else -> PortForwardPhase.Off
        }
}

enum class PortForwardValidationError {
    InvalidListenPort,
    InvalidListenRange,
    RangeTooWide,
    InvalidTargetAddress,
    InvalidTargetPort,
    TargetRangeOverflow,
    InvalidLabel,
    TooManyRules,
    TooManyTotalPorts,
    OverlappingRule,
    InvalidSourceCidr,
    InvalidIpv4SourceCidr,
    TooManySources,
    DebugPortForbidden,
    RulesRequiredToEnable,
    SelfLoopTarget,
}

object PortForwardValidation {
    const val MAX_RULES = 32
    const val MAX_RANGE_SPAN = 16
    const val MAX_TOTAL_PORTS = 128
    const val MAX_ALLOWED_SOURCES = 32
    const val MAX_LABEL_LEN = 64

    val sensitiveDebugPorts: Set<Int> = setOf(5037, 5554, 5555)

    private val ipv4Regex = Regex("^(?:[0-9]{1,3}\\.){3}[0-9]{1,3}$")
    private val ipv6CharsRegex = Regex("^[0-9a-fA-F:]+(?:\\.[0-9]{1,3}){0,3}$")

    fun parsePortRange(raw: String): Pair<Int, Int?>? {
        val text = raw.trim()
        if (text.isEmpty()) return null
        val dash = text.indexOf('-')
        if (dash < 0) {
            val port = text.toIntOrNull()?.takeIf { it in 1..65535 && it.toString() == text } ?: return null
            return port to null
        }
        if (text.indexOf('-', dash + 1) >= 0) return null
        val startStr = text.substring(0, dash).trim()
        val endStr = text.substring(dash + 1).trim()
        val start = startStr.toIntOrNull()?.takeIf { it in 1..65535 && it.toString() == startStr } ?: return null
        val end = endStr.toIntOrNull()?.takeIf { it in 1..65535 && it.toString() == endStr } ?: return null
        return start to end
    }

    fun parseNumericIp(raw: String): InetAddress? {
        val trimmed = raw.trim().removePrefix("[").removeSuffix("]")
        if (trimmed.isEmpty()) return null
        if (ipv4Regex.matches(trimmed)) {
            val octets = trimmed.split('.')
            val bytes = ByteArray(4)
            for (i in 0 until 4) {
                val part = octets[i]
                val value = part.toIntOrNull()?.takeIf { it in 0..255 && it.toString() == part } ?: return null
                bytes[i] = value.toByte()
            }
            return InetAddress.getByAddress(bytes)
        }
        if (':' in trimmed && ipv6CharsRegex.matches(trimmed)) {
            return runCatching { InetAddress.getByName(trimmed) as? Inet6Address }.getOrNull()
        }
        return null
    }

    fun isValidTargetAddress(raw: String): Boolean {
        val addr = parseNumericIp(raw) ?: return false
        return when (addr) {
            is Inet4Address -> {
                val broadcast = addr.address.all { it == (-1).toByte() }
                !addr.isAnyLocalAddress && !addr.isMulticastAddress && !broadcast
            }
            is Inet6Address -> {
                !addr.isAnyLocalAddress && !addr.isMulticastAddress && !addr.isLinkLocalAddress
            }
            else -> false
        }
    }

    fun isLoopbackTarget(raw: String): Boolean = parseNumericIp(raw)?.isLoopbackAddress == true

    fun touchesSensitiveDebugPort(rule: PortForwardRule): Boolean {
        val listenHit = sensitiveDebugPorts.any { it in rule.listenPort..rule.effectiveListenEnd }
        val targetHit = sensitiveDebugPorts.any { it in rule.targetPort..rule.targetPortEnd }
        return listenHit || targetHit
    }

    fun validateRule(
        protocol: PortForwardProtocol,
        listenText: String,
        targetAddressText: String,
        targetPortText: String,
        labelText: String,
        enabled: Boolean,
        existingRules: List<PortForwardRule>,
        ignoreIndex: Int? = null,
        capabilities: PortForwardCapabilities = PortForwardCapabilities(),
        entranceAddress: String? = null,
    ): Pair<PortForwardRule?, PortForwardValidationError?> {
        val range = parsePortRange(listenText) ?: return null to PortForwardValidationError.InvalidListenPort
        val listenStart = range.first
        val listenEnd = range.second ?: listenStart
        if (listenEnd < listenStart) return null to PortForwardValidationError.InvalidListenRange
        val span = listenEnd - listenStart
        if (span >= MAX_RANGE_SPAN) return null to PortForwardValidationError.RangeTooWide

        val targetRaw = targetAddressText.trim().ifEmpty { PortForwardRule.DEFAULT_TARGET_ADDRESS }
        val parsedTarget = parseNumericIp(targetRaw)
        if (parsedTarget == null || !isValidTargetAddress(targetRaw)) {
            return null to PortForwardValidationError.InvalidTargetAddress
        }

        val portTrim = targetPortText.trim()
        val targetPort = portTrim.toIntOrNull()?.takeIf { it in 1..65535 && it.toString() == portTrim }
            ?: return null to PortForwardValidationError.InvalidTargetPort
        if (targetPort + span > 65535) return null to PortForwardValidationError.TargetRangeOverflow

        val label = if (capabilities.supportsRuleLabels) labelText.trim() else ""
        if (label.length > MAX_LABEL_LEN || label.any { it.isISOControl() }) {
            return null to PortForwardValidationError.InvalidLabel
        }

        val candidate = PortForwardRule(
            protocol = protocol,
            listenPort = listenStart,
            listenPortEnd = listenEnd.takeIf { it != listenStart },
            targetAddress = parsedTarget.hostAddress ?: targetRaw,
            targetPort = targetPort,
            enabled = if (capabilities.supportsPerRuleToggle) enabled else true,
            label = label,
        )

        if (capabilities.forbidsDebugPorts && touchesSensitiveDebugPort(candidate)) {
            return null to PortForwardValidationError.DebugPortForbidden
        }

        val remaining = existingRules.filterIndexed { index, _ -> index != ignoreIndex }
        if (remaining.size >= MAX_RULES) return null to PortForwardValidationError.TooManyRules
        if (remaining.sumOf(PortForwardRule::expandedCount) + candidate.protocol.expandedCount() > MAX_RULES) {
            return null to PortForwardValidationError.TooManyRules
        }
        if (remaining.sumOf(PortForwardRule::expandedPortCount) + candidate.expandedPortCount > MAX_TOTAL_PORTS) {
            return null to PortForwardValidationError.TooManyTotalPorts
        }
        if (remaining.any { it.conflictsWith(candidate) }) {
            return null to PortForwardValidationError.OverlappingRule
        }
        val entrance = entranceAddress?.trim()?.takeIf(String::isNotEmpty)
        if (entrance != null && candidate.enabled) {
            val allEnabled = (remaining + candidate).filter(PortForwardRule::enabled)
            val loops = allEnabled.any { rule ->
                rule.targetAddress == entrance && allEnabled.any { other ->
                    rule.protocol.overlaps(other.protocol) &&
                        rule.targetPort <= other.effectiveListenEnd &&
                        other.listenPort <= rule.targetPortEnd
                }
            }
            if (loops) return null to PortForwardValidationError.SelfLoopTarget
        }
        return candidate to null
    }

    fun parseAllowedSources(
        raw: String,
        capabilities: PortForwardCapabilities = PortForwardCapabilities(),
    ): Pair<List<String>?, PortForwardValidationError?> {
        if (raw.isBlank()) return emptyList<String>() to null
        val tokens = raw.split(',', '\n', ';')
            .map(String::trim)
            .filter(String::isNotEmpty)
        if (tokens.size > MAX_ALLOWED_SOURCES) return null to PortForwardValidationError.TooManySources
        val canonical = sortedSetOf<String>()
        for (token in tokens) {
            val slash = token.indexOf('/')
            if (slash <= 0 || token.indexOf('/', slash + 1) >= 0) {
                return null to sourceError(capabilities)
            }
            val addrStr = token.substring(0, slash).trim()
            val lenStr = token.substring(slash + 1).trim()
            val addr = parseNumericIp(addrStr) ?: return null to sourceError(capabilities)
            if (!capabilities.supportsIpv6Sources && addr !is Inet4Address) {
                return null to PortForwardValidationError.InvalidIpv4SourceCidr
            }
            val prefixLen = lenStr.toIntOrNull()?.takeIf { lenStr.all(Char::isDigit) }
                ?: return null to sourceError(capabilities)
            val maxLen = if (addr is Inet4Address) 32 else 128
            if (prefixLen !in 0..maxLen) return null to sourceError(capabilities)
            val bytes = addr.address.copyOf()
            val fullBytes = prefixLen / 8
            val remBits = prefixLen % 8
            if (fullBytes < bytes.size) {
                if (remBits > 0) {
                    val mask = (0xFF shl (8 - remBits)) and 0xFF
                    bytes[fullBytes] = (bytes[fullBytes].toInt() and mask).toByte()
                    for (i in fullBytes + 1 until bytes.size) bytes[i] = 0
                } else {
                    for (i in fullBytes until bytes.size) bytes[i] = 0
                }
            }
            val masked = InetAddress.getByAddress(bytes).hostAddress
            canonical += "$masked/$prefixLen"
        }
        return canonical.toList() to null
    }

    private fun sourceError(capabilities: PortForwardCapabilities): PortForwardValidationError =
        if (capabilities.supportsIpv6Sources) PortForwardValidationError.InvalidSourceCidr
        else PortForwardValidationError.InvalidIpv4SourceCidr
}

private fun PortForwardRule.expandedCount(): Int = protocol.expandedCount()
