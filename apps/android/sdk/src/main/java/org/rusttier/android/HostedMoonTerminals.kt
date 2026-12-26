package org.rusttier.android

import org.json.JSONObject
import java.util.UUID

/**
 * Bounded Moon diagnostics for one signed target and one owner, epoch, and binding.
 * An owner-collected instance outlives the screen. Closing a screen has no effect on its requests.
 * This records callbacks from the hosted session and does not grant measurement permission.
 */
class HostedMoonTerminals @JvmOverloads constructor(
    private val target: HostedMoonTarget, private val epoch: Long, private val binding: Long,
    private val owner: Any? = null,
) {
    enum class Action { Probe, Upload, Download, Both }
    enum class Leg(internal val kind: String) {
        Probe("probe_moon"), Qualification("qualify_moon_speed"), Measurement("measure_moon_speed"),
    }
    enum class Outcome { Verified, Complete, Denied, QualificationUnconfirmed, MeasurementUnconfirmed,
        Unavailable, Timeout, Cancelled, ScopeChanged, Unsupported, Busy, Unknown }
    enum class Cancellation { UserButton, PageClosed, ScopeChanged }
    enum class LocalFailure { Busy, Timeout, Unavailable }

    class Request internal constructor(
        val id: String,
        val action: Action,
        internal val startedMs: Long,
        internal val durationMs: Int,
    )

    data class ConnectError(val kind: String, val rawOsError: Int?)

    data class Transfer(
        val receivedBytes: Long, val durationMs: Double,
        /** Payload admitted to the sending engine; absent for a receiver-only window. */
        val submittedBytes: Long? = null,
    ) {
        val megabitsPerSecond: Double get() = receivedBytes.toDouble() * 0.008 / durationMs
    }

    @ConsistentCopyVisibility
    data class Terminal internal constructor(
        val requestId: String,
        val action: Action,
        val outcome: Outcome,
        val phase: String,
        val cancellation: Cancellation? = null,
        val connectError: ConnectError? = null,
        val probeElapsedMs: Long? = null,
        val upload: Transfer? = null,
        val download: Transfer? = null,
        val roundTripMs: Double? = null,
        val jitterMs: Double? = null,
    )

    private class Active(val request: Request) {
        var token: Long? = null
        var leg: Leg? = null
        var qualification: Long? = null
        val observations = ArrayDeque<HostedMoonLiveProgress>()
        var diagnostics: HostedMoonSpeedDiagnostics? = null
    }

    private val active = mutableMapOf<Action, Active>()
    private val current = mutableMapOf<Action, String>()
    // Keep the terminal independent of JSON export. Repeated taps and owner
    // cancellation need no serialization on the callback thread.
    private class Retained(val terminal: Terminal, snapshot: () -> HostedMoonSnapshot.Finished) {
        val snapshot by lazy(snapshot)
    }
    private val finished = linkedMapOf<String, Retained>()
    private var retired = false

    /** A second request for a busy action finishes locally. Look it up by
     * request ID. The action still points at its original cancellable token. */
    @Synchronized
    fun begin(action: Action, startedMs: Long, durationMs: Int = 0): Request =
        Request(UUID.randomUUID().toString(), action, startedMs, durationMs).also { request ->
            when {
                retired -> finish(request, Terminal(request.id, action, Outcome.ScopeChanged, "lifecycle"), startedMs)
                action in active -> finish(request, Terminal(request.id, action, Outcome.Busy, "local"), startedMs)
                else -> {
                    current[action] = request.id
                    active[action] = Active(request)
                }
            }
        }

    /** Register the token returned by the actual native request before consuming its callback. */
    @Synchronized
    fun expect(request: Request, leg: Leg, token: Long): Boolean {
        val pending = active[request.action]?.takeIf { it.request === request } ?: return false
        if (token <= 0 || !canExpect(pending, leg)) return false
        pending.leg = leg
        pending.token = token
        return true
    }

    private fun canExpect(pending: Active, leg: Leg): Boolean {
        if (pending.token != null) return false
        return when (leg) {
            Leg.Probe -> pending.request.action == Action.Probe
            Leg.Qualification -> pending.request.action != Action.Probe && pending.qualification == null
            Leg.Measurement -> pending.qualification != null
        }
    }

    /**
     * Observe a terminal from the captured hosted owner. A confirmed qualification is
     * an intermediate step. The host can submit its normal measurement with that grant.
     */
    @Synchronized
    fun observe(request: Request, reply: JSONObject, nowMs: Long): Terminal? {
        val pending = active[request.action]?.takeIf { it.request === request } ?: return null
        val token = pending.token ?: return null
        val leg = pending.leg ?: return null
        if (reply.optString("token") != token.toString() || reply.optString("epoch") != epoch.toString()) return null
        val state = reply.optString("state")
        // The native publisher strips kind/target when it retires an epoch.
        if (!(state == "retired" && !reply.has("kind")) &&
            (reply.optString("kind") != leg.kind || !matchesTarget(reply.optJSONObject("target")))
        ) return null
        val receipt = reply.optJSONObject("terminalReceipt")
        if (receipt != null && receipt.optString("binding") != binding.toString()) return null
        if (leg == Leg.Qualification && state == "confirmed" && reply.optString("qualification") == token.toString()) {
            pending.qualification = token
            pending.token = null
            return null
        }

        val elapsed = integer(reply, "elapsedMs").takeIf { leg == Leg.Probe && state == "verified" }
        val upload = received(reply, "upload").takeIf {
            leg == Leg.Measurement && state == "complete" && request.action != Action.Download
        }
        val download = received(reply, "download").takeIf {
            leg == Leg.Measurement && state == "complete" && request.action != Action.Upload
        }
        val complete = when (request.action) {
            Action.Probe -> false
            Action.Upload -> upload != null
            Action.Download -> download != null
            Action.Both -> upload != null && download != null
        }
        val outcome = when (state) {
            "verified" -> if (elapsed != null) Outcome.Verified else Outcome.Unknown
            "complete" -> if (complete) Outcome.Complete else Outcome.MeasurementUnconfirmed
            "unauthorized" -> Outcome.Denied
            "qualification-required", "unconfirmed" ->
                if (leg == Leg.Probe) Outcome.Unknown else Outcome.QualificationUnconfirmed
            "measurement-unconfirmed" -> Outcome.MeasurementUnconfirmed
            "unavailable", "unverified", "refused", "dns-failed" -> Outcome.Unavailable
            "timeout", "timed-out" -> Outcome.Timeout
            "cancelled" -> Outcome.Cancelled
            "retired", "target-changed" -> Outcome.ScopeChanged
            "unsupported" -> Outcome.Unsupported
            "busy" -> Outcome.Busy
            else -> Outcome.Unknown
        }
        val reportedPhase = receipt?.let { receiptPhase(it, leg, state) }
        val connect = receipt?.takeIf {
            reportedPhase == "connect" && it.opt("reason") == "connect-failed"
        }?.optJSONObject("connectError")?.let {
            val kind = it.optString("kind").takeIf(connectKinds::contains) ?: "unknown"
            ConnectError(kind, integer(it, "rawOsError")?.takeIf { code -> code in 1..Int.MAX_VALUE.toLong() }?.toInt())
        }
        val phase = reportedPhase ?: when {
            outcome == Outcome.Denied -> "authorization"
            outcome == Outcome.Cancelled || outcome == Outcome.ScopeChanged -> "lifecycle"
            outcome == Outcome.QualificationUnconfirmed || leg == Leg.Qualification -> "qualification"
            outcome == Outcome.MeasurementUnconfirmed || outcome == Outcome.Complete -> "measurement"
            leg == Leg.Probe -> "probe"
            else -> "unknown"
        }
        // The native publisher attaches this receipt only after checking
        // the current binding and authorization again. Do not derive partial
        // results from live samples, cancellation, or retirement.
        val partialDownload = reply.optJSONObject("confirmedDownload")?.takeIf {
            leg == Leg.Measurement && request.action == Action.Both &&
                outcome in setOf(Outcome.Timeout, Outcome.Unavailable, Outcome.MeasurementUnconfirmed) &&
                reportedPhase == "measurement" && it.opt("version") == 1
        }?.let { receiveDirection(it, allowUnknownZero = true) }
        return finish(request, Terminal(request.id, request.action, outcome, phase, connectError = connect,
            probeElapsedMs = elapsed, upload = upload.takeIf { complete },
            download = download.takeIf { complete } ?: partialDownload,
            roundTripMs = decimal(reply, "latencyMs").takeIf { complete },
            jitterMs = decimal(reply, "jitterMs").takeIf { complete }), nowMs)
    }

    /** Consume an RT-owner callback. This does not require any host proxy state or receipts. */
    @Synchronized
    fun acceptOwnerReply(sourceOwner: Any, request: Request, reply: JSONObject, nowMs: Long): HostedMoonUpdate? {
        if (owner !== sourceOwner) return null
        if (reply.opt("kind") == "moon_speed_progress") {
            return observeProgress(sourceOwner, request, reply, nowMs)?.let(HostedMoonUpdate::Progress)
        }
        val pending = active[request.action]?.takeIf { it.request === request } ?: return null
        val expectedQualification = pending.token.takeIf { pending.leg == Leg.Qualification && pending.qualification == null }
        if (expectedQualification != null && reply.opt("state") == "confirmed" && reply.opt("moonEndpoint") != true) return null
        if (observe(request, reply, nowMs) != null) return result(request.id)?.let(HostedMoonUpdate::Finished)
        if (expectedQualification != null && pending.qualification != null) {
            return HostedMoonUpdate.Qualified(request.id, expectedQualification)
        }
        return null
    }

    /**
     * Feed the same trusted owner callback before returning the matching terminal.
     * Events for a different owner, installed epoch, request, transport, or direction are ignored.
     */
    @Synchronized
    fun observeProgress(sourceOwner: Any, request: Request, event: JSONObject, nowMs: Long): HostedMoonLiveProgress? {
        if (owner !== sourceOwner || event.opt("kind") != "moon_speed_progress" ||
            event.opt("version") != 1 || event.opt("epoch") != epoch.toString() ||
            event.opt("binding") != binding.toString()
        ) return null
        val pending = active[request.action]?.takeIf { it.request === request && it.leg == Leg.Measurement } ?: return null
        val token = pending.token ?: return null
        if (event.opt("token") != token.toString()) return null
        val transport = target.endpoint.substringBefore("://")
        if (transport !in setOf("tcp", "udp") || event.opt("transport") != transport) return null
        val phase = HostedMoonLiveProgress.Phase.entries.firstOrNull { it.wire == event.opt("phase") } ?: return null
        if (phase == HostedMoonLiveProgress.Phase.Upload && request.action == Action.Download ||
            phase == HostedMoonLiveProgress.Phase.Download && request.action == Action.Upload
        ) return null
        val previous = pending.observations.lastOrNull()
        val sequence = integer(event, "sequence")?.takeIf { it > (previous?.sequence ?: 0) } ?: return null
        val elapsed = decimal(event, "elapsedMs") ?: return null
        if (previous != null && (phase.ordinal < previous.phase.ordinal ||
            (phase == previous.phase && elapsed < previous.elapsedMs))) return null
        val mbps = decimal(event, "mbps")
        val source = when (phase) {
            HostedMoonLiveProgress.Phase.Latency -> null
            HostedMoonLiveProgress.Phase.Download -> HostedMoonLiveProgress.SampleSource.LocalUniqueReceived
            HostedMoonLiveProgress.Phase.Upload -> HostedMoonLiveProgress.SampleSource.LocalSubmitted
        }?.takeIf { mbps != null && event.opt("sampleSource") == it.wire }
        if (mbps != null && source == null) return null
        val live = HostedMoonLiveProgress(request.id, sequence, phase, elapsed, mbps, source, decimal(event, "latencyMs"),
            decimal(event, "loadedLatencyMs"), decimal(event, "jitterMs"))
        if (pending.observations.size == MAX_SPEED_DIAGNOSTIC_EVENTS) pending.observations.removeFirst()
        pending.observations.addLast(live)
        val sanitized = JSONObject().put("kind", "progress").put("phase", phase.wire).put("elapsedMs", elapsed)
            .put("mbps", mbps).put("sampleSource", source?.wire).put("latencyMs", live.latencyMs)
            .put("loadedLatencyMs", live.loadedLatencyMs).put("jitterMs", live.jitterMs)
        pending.diagnostics = (pending.diagnostics ?: HostedMoonSpeedDiagnostics(transport, request.durationMs, request.startedMs))
            .observe(sanitized, nowMs)
        return live
    }

    /** Finish a local submission/collector failure. This never reports peer refusal or measured bytes. */
    @Synchronized
    fun finishLocalFailure(request: Request, cause: LocalFailure, nowMs: Long): Terminal? {
        if (active[request.action]?.request !== request) return null
        val outcome = when (cause) {
            LocalFailure.Busy -> Outcome.Busy
            LocalFailure.Timeout -> Outcome.Timeout
            LocalFailure.Unavailable -> Outcome.Unavailable
        }
        return finish(request, Terminal(request.id, request.action, outcome, "local"), nowMs)
    }

    /** Capture the actual local action before asking the same session to cancel its native token. */
    @Synchronized
    fun cancel(request: Request, source: Cancellation, nowMs: Long): Terminal? {
        if (active[request.action]?.request !== request) return null
        return finish(request, Terminal(request.id, request.action, Outcome.Cancelled, "lifecycle", source), nowMs)
    }

    /** The current request for this action, including an active request without a terminal. */
    @Synchronized
    fun snapshot(action: Action): HostedMoonSnapshot? = current[action]?.let(::snapshot)

    /** Resolve an exact request within this owner, epoch, and binding, including retained history. */
    @Synchronized
    fun snapshot(requestId: String): HostedMoonSnapshot? {
        val pending = active.values.firstOrNull { it.request.id == requestId }
        return pending?.let {
            HostedMoonSnapshot.Active(
                it.request, it.qualification != null, it.observations.toList(),
                (it.diagnostics ?: diagnostics(it.request)).toHostedJson(it.request.id, it.request.action),
            )
        } ?: finished[requestId]?.snapshot
    }

    @Synchronized
    internal fun terminal(requestId: String): Terminal? = finished[requestId]?.terminal

    @Synchronized
    fun latest(action: Action): Terminal? = current[action]?.let(::terminal)

    /** Return a terminal only for the latest request for this action. */
    fun result(action: Action): HostedMoonResult? = (snapshot(action) as? HostedMoonSnapshot.Finished)?.result

    fun result(requestId: String): HostedMoonResult? = (snapshot(requestId) as? HostedMoonSnapshot.Finished)?.result

    /** Existing export entry returns only the current request's terminal diagnostics. */
    fun export(action: Action): String? = result(action)?.diagnosticJson

    /** User-initiated export for an exact request. No target, owner, epoch, or native token is serialized. */
    fun export(requestId: String): String? = snapshot(requestId)?.diagnosticJson

    @Synchronized
    internal fun matchesScope(scopeEpoch: Long, scopeBinding: Long): Boolean =
        !retired && epoch == scopeEpoch && binding == scopeBinding

    @Synchronized
    internal fun collect(reply: JSONObject, nowMs: Long) {
        if (owner == null || reply.opt("epoch") != epoch.toString()) return
        val pending = active.values.firstOrNull { it.token?.toString() == reply.opt("token") } ?: return
        acceptOwnerReply(owner, pending.request, reply, nowMs)
    }

    @Synchronized
    internal fun submit(
        request: Request, leg: Leg, enqueue: (qualification: Long?) -> Long?,
    ): Long? {
        val pending = active[request.action]?.takeIf { it.request === request } ?: return null
        if (!canExpect(pending, leg)) return null
        val token = enqueue(pending.qualification) ?: return null
        return token.takeIf { expect(request, leg, it) }
    }

    @Synchronized
    internal fun cancelOwned(request: Request, source: Cancellation, nowMs: Long, cancelNative: (Long) -> Unit): Terminal? {
        val pending = active[request.action]?.takeIf { it.request === request } ?: return null
        val terminal = cancel(request, source, nowMs) ?: return null
        pending.token?.let(cancelNative)
        return terminal
    }

    @Synchronized
    internal fun hasActive(): Boolean = active.isNotEmpty()

    @Synchronized
    internal fun retire(nowMs: Long) {
        retired = true
        for (pending in active.values.toList()) {
            val request = pending.request
            finish(request, Terminal(request.id, request.action, Outcome.ScopeChanged, "lifecycle",
                Cancellation.ScopeChanged), nowMs)
        }
        current.clear()
    }

    private fun diagnostics(request: Request): HostedMoonSpeedDiagnostics {
        val transport = target.endpoint.substringBefore("://").takeIf { it in setOf("tcp", "udp") } ?: "moon"
        return HostedMoonSpeedDiagnostics(transport, request.durationMs, request.startedMs)
    }

    private fun finish(request: Request, terminal: Terminal, nowMs: Long): Terminal {
        // Busy belongs only to the rejected request. Never transfer progress,
        // cancellation or qualification state from the existing action.
        val pending = active[request.action]?.takeIf { it.request === request }
        if (pending != null) active.remove(request.action)
        val record = pending?.diagnostics ?: diagnostics(request)
        val observations = pending?.observations?.toList().orEmpty()
        finished[request.id] = Retained(terminal) {
            val export = record.finishHosted(terminal, nowMs).toHostedJson(request.id, request.action)
            HostedMoonSnapshot.Finished(request, observations, HostedMoonResult(terminal, export))
        }
        if (finished.size > MAX_FINISHED_REQUESTS) {
            val discard = finished.keys.first { it !in current.values }
            finished.remove(discard)
        }
        return terminal
    }

    private fun matchesTarget(value: JSONObject?): Boolean =
        value != null && value.optString("world") == target.world && value.optString("revision") == target.revision &&
            value.optString("root") == target.root && value.optString("endpoint") == target.endpoint &&
            value.optString("network") == target.network

    private companion object {
        const val MAX_FINISHED_REQUESTS = 8
        val connectKinds = setOf("connection-refused", "connection-reset", "connection-aborted", "network-unreachable",
            "host-unreachable", "not-connected", "address-not-available", "permission-denied", "timed-out", "unknown")

        // A measurement can fail while revalidating the endpoint, before any data transfer.
        // Only expose phase/reason combinations produced by the v1 Moon terminal publisher.
        fun receiptPhase(receipt: JSONObject, leg: Leg, state: String): String? {
            if (receipt.opt("version") != 1) return null
            val phase = receipt.opt("phase") as? String ?: return null
            val reason = receipt.opt("reason")
            if (phase == "connect" && leg != Leg.Qualification) {
                return phase.takeIf {
                    (reason == "connect-failed" && state in setOf("refused", "timeout", "unavailable")) ||
                        (leg == Leg.Measurement && state == "timeout" && reason == state)
                }
            }
            if (reason != state) return null
            return phase.takeIf {
                when (phase) {
                    "resolve" -> leg != Leg.Qualification && state == "dns-failed"
                    "probe" -> (leg == Leg.Probe && state == "verified") ||
                        (leg != Leg.Qualification && state in setOf("unavailable", "unverified", "refused", "timeout"))
                    "qualification" -> (leg == Leg.Measurement && state == "qualification-required") ||
                        (leg == Leg.Qualification && state in setOf("qualification-required", "unconfirmed", "unauthorized",
                            "busy", "timeout", "unavailable", "cancelled", "target-changed", "retired"))
                    "measurement" -> leg == Leg.Measurement && state in setOf("complete", "measurement-unconfirmed",
                        "unauthorized", "busy", "timeout", "unavailable", "cancelled")
                    "lifecycle" -> state in setOf("cancelled", "retired", "target-changed")
                    else -> false
                }
            }
        }

        fun received(value: JSONObject, name: String): Transfer? {
            val direction = value.optJSONObject(name) ?: return null
            return receiveDirection(direction, allowUnknownZero = name == "download")
        }

        private fun receiveDirection(direction: JSONObject, allowUnknownZero: Boolean): Transfer? {
            val bytes = integer(direction, "bytesReceived") ?: return null
            val duration = decimal(direction, "durationMs")?.takeIf { it > 0 } ?: return null
            // The TCP receiver-owned download has no sender report and its
            // native zero bytesSent is an unknown count, even on real zero.
            val submitted = integer(direction, "bytesSent")?.takeIf {
                it >= bytes && (!allowUnknownZero || it != 0L)
            }
            return Transfer(bytes, duration, submitted).takeIf { it.megabitsPerSecond.isFinite() }
        }

        fun decimal(value: JSONObject, name: String): Double? =
            (value.opt(name) as? Number)?.toDouble()?.takeIf { it.isFinite() && it >= 0 }

        fun integer(value: JSONObject, name: String): Long? = when (val raw = value.opt(name)) {
            is Int -> raw.toLong().takeIf { it >= 0 }
            is Long -> raw.takeIf { it >= 0 }
            else -> null
        }
    }
}
