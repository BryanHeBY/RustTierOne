package org.rusttier.android

/** One authenticated engine observation. A null [mbps] is an elapsed/RTT/phase event, not a sample. */
@ConsistentCopyVisibility
data class HostedMoonLiveProgress internal constructor(
    val requestId: String,
    val sequence: Long,
    val phase: Phase,
    val elapsedMs: Double,
    val mbps: Double?,
    val sampleSource: SampleSource?,
    val latencyMs: Double?,
    val loadedLatencyMs: Double?,
    val jitterMs: Double?,
) {
    enum class Phase(internal val wire: String) { Latency("latency"), Download("download"), Upload("upload") }

    /** Upload live samples count local submissions. Only the terminal can confirm remote receipts. */
    enum class SampleSource(internal val wire: String) {
        LocalUniqueReceived("local-unique-received"),
        LocalSubmitted("local-submitted"),
    }
}

/** A terminal result and its ready-to-share, bounded redacted log from the same request. */
@ConsistentCopyVisibility
data class HostedMoonResult internal constructor(
    val terminal: HostedMoonTerminals.Terminal,
    val diagnosticJson: String,
)


/** A copy of one request's current state and retained real observations. */
sealed interface HostedMoonSnapshot {
    val request: HostedMoonTerminals.Request
    val observations: List<HostedMoonLiveProgress>
    val diagnosticJson: String

    @ConsistentCopyVisibility
    data class Active internal constructor(
        override val request: HostedMoonTerminals.Request,
        val qualified: Boolean,
        override val observations: List<HostedMoonLiveProgress>,
        override val diagnosticJson: String,
    ) : HostedMoonSnapshot

    @ConsistentCopyVisibility
    data class Finished internal constructor(
        override val request: HostedMoonTerminals.Request,
        override val observations: List<HostedMoonLiveProgress>,
        val result: HostedMoonResult,
    ) : HostedMoonSnapshot {
        override val diagnosticJson: String get() = result.diagnosticJson
    }
}

/** Events from the RT management slot after checking the owning runtime and request. */
sealed interface HostedMoonUpdate {
    data class Qualified(val requestId: String, val qualification: Long) : HostedMoonUpdate
    data class Progress(val observation: HostedMoonLiveProgress) : HostedMoonUpdate
    data class Finished(val result: HostedMoonResult) : HostedMoonUpdate
}
