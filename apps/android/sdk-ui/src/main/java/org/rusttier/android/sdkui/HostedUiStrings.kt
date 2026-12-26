// Localizable user-facing messages for :sdk-ui hosted adapters and mappers.
package org.rusttier.android.sdkui

import android.content.Context
import org.rusttier.android.HostedBootAutoConnectStore
import org.rusttier.android.RustTierAndroidRoutePlanner
import org.rusttier.android.ui.PortForwardPhase

interface HostedUiStrings {
    fun portForwardPhaseDetail(phase: PortForwardPhase): String?
    fun portForwardIssue(code: String): String
    fun portForwardInvalidRule(listenDisplay: String, targetDisplay: String): String
    val portForwardInvalidDrafts: String
    val portForwardConflictDrafts: String
    val portForwardChangedDrafts: String
    val portForwardNoEnabledRules: String

    fun startOnBootSubtitle(networkId: String, routeRevision: Long): String
    val startOnBootChanged: String
    val startOnBootInvalidTarget: String
    val startOnBootTargetRequired: String
    fun startOnBootIssue(issue: HostedBootAutoConnectStore.Issue): String

    fun routeConflictReason(reason: RustTierAndroidRoutePlanner.ConflictReason): String

    companion object {
        val English: HostedUiStrings = object : HostedUiStrings {
            override fun portForwardPhaseDetail(phase: PortForwardPhase): String? = when (phase) {
                PortForwardPhase.NeedsReapply ->
                    "Saved rules or sources differ from the active session. Reapply to update listeners."
                PortForwardPhase.Waiting -> "Waiting for an active hosted network connection."
                PortForwardPhase.Stopping -> "Withdrawing active listeners."
                PortForwardPhase.Applying -> "Confirming tunnel scope and opening listeners."
                else -> null
            }

            override fun portForwardIssue(code: String): String = when (code) {
                "stale_owner" -> "Connect a hosted network before enabling port forwarding."
                "configuration_changed" -> "Rules changed while applying. Review and reapply."
                "configuration_unreadable" -> "Could not read saved port-forwarding rules."
                "invalid_rules" -> "Check that enabled rules are valid and within limits."
                "target_disallowed" -> "The host does not permit this forwarding destination."
                "enter_target_address" -> "Every forwarding rule requires a target IP address."
                "mapping_targets_own_entry" -> "A forwarding rule cannot target its own entrance port."
                "select_signed_address" -> "Select which signed IPv4 entrance address to listen on."
                "source_subnets_unavailable" -> "Source subnet filtering is unavailable in this build."
                "binding_unconfirmed" -> "Could not verify the active tunnel scope for listeners."
                "local_entry_unavailable" -> "Could not open local entrance listeners on the tunnel."
                "debug_safety_denied" -> "Debug ports are blocked by runtime safety policy."
                "preference_corrupt" -> "Saved forwarding preference is corrupt."
                "preference_unavailable" -> "Saved forwarding preference is unavailable."
                "preference_revision_exhausted" -> "Forwarding preference revision counter is exhausted."
                "preference_changed" -> "Forwarding preference changed concurrently. Retry."
                "superseded" -> "Superseded by a newer port-forwarding action."
                "request_pending" -> "A previous forwarding transition is still settling."
                "invalid_selection" -> "Selected configuration or entrance address is invalid."
                else -> code
            }

            override fun portForwardInvalidRule(listenDisplay: String, targetDisplay: String): String =
                "Invalid port-forwarding rule: $listenDisplay -> $targetDisplay"

            override val portForwardInvalidDrafts: String = "Rules or source CIDRs are invalid."
            override val portForwardConflictDrafts: String = "Forwarding rules overlap on the same protocol."
            override val portForwardChangedDrafts: String = "Saved rules changed concurrently. Retry."
            override val portForwardNoEnabledRules: String =
                "Add at least one enabled rule before enabling port forwarding."

            override fun startOnBootSubtitle(networkId: String, routeRevision: Long): String =
                "Restores $networkId (rev $routeRevision) after reboot."

            override val startOnBootChanged: String = "Start-on-boot preference changed concurrently."
            override val startOnBootInvalidTarget: String = "Invalid confirmed network route metadata."
            override val startOnBootTargetRequired: String =
                "Connect and confirm a network route once before enabling start on boot."

            override fun startOnBootIssue(issue: HostedBootAutoConnectStore.Issue): String = when (issue) {
                HostedBootAutoConnectStore.Issue.Corrupt -> "Start-on-boot preference is corrupt."
                HostedBootAutoConnectStore.Issue.Unavailable -> "Start-on-boot preference is unavailable."
                HostedBootAutoConnectStore.Issue.RevisionExhausted -> "Start-on-boot preference revision exhausted."
            }

            override fun routeConflictReason(reason: RustTierAndroidRoutePlanner.ConflictReason): String =
                when (reason) {
                    RustTierAndroidRoutePlanner.ConflictReason.DuplicatePhysicalAddress ->
                        "duplicates a physical interface address"
                    RustTierAndroidRoutePlanner.ConflictReason.RustTierAddressInHostTransport ->
                        "overlaps the host transport address range"
                    RustTierAndroidRoutePlanner.ConflictReason.HostTransportAddressOnPhysicalLan ->
                        "host transport address overlaps the physical LAN"
                }
        }

        fun from(context: Context): HostedUiStrings {
            val appContext = context.applicationContext ?: context
            return object : HostedUiStrings {
                override fun portForwardPhaseDetail(phase: PortForwardPhase): String? = when (phase) {
                    PortForwardPhase.NeedsReapply ->
                        appContext.getString(R.string.rusttier_sdkui_pf_phase_needs_reapply)
                    PortForwardPhase.Waiting ->
                        appContext.getString(R.string.rusttier_sdkui_pf_phase_waiting)
                    PortForwardPhase.Stopping ->
                        appContext.getString(R.string.rusttier_sdkui_pf_phase_stopping)
                    PortForwardPhase.Applying ->
                        appContext.getString(R.string.rusttier_sdkui_pf_phase_applying)
                    else -> null
                }

                override fun portForwardIssue(code: String): String {
                    val resId = when (code) {
                        "stale_owner" -> R.string.rusttier_sdkui_pf_issue_stale_owner
                        "configuration_changed" -> R.string.rusttier_sdkui_pf_issue_configuration_changed
                        "configuration_unreadable" -> R.string.rusttier_sdkui_pf_issue_configuration_unreadable
                        "invalid_rules" -> R.string.rusttier_sdkui_pf_issue_invalid_rules
                        "target_disallowed" -> R.string.rusttier_sdkui_pf_issue_target_disallowed
                        "enter_target_address" -> R.string.rusttier_sdkui_pf_issue_enter_target_address
                        "mapping_targets_own_entry" -> R.string.rusttier_sdkui_pf_issue_mapping_targets_own_entry
                        "select_signed_address" -> R.string.rusttier_sdkui_pf_issue_select_signed_address
                        "source_subnets_unavailable" -> R.string.rusttier_sdkui_pf_issue_source_subnets_unavailable
                        "binding_unconfirmed" -> R.string.rusttier_sdkui_pf_issue_binding_unconfirmed
                        "local_entry_unavailable" -> R.string.rusttier_sdkui_pf_issue_local_entry_unavailable
                        "debug_safety_denied" -> R.string.rusttier_sdkui_pf_issue_debug_safety_denied
                        "preference_corrupt" -> R.string.rusttier_sdkui_pf_issue_preference_corrupt
                        "preference_unavailable" -> R.string.rusttier_sdkui_pf_issue_preference_unavailable
                        "preference_revision_exhausted" ->
                            R.string.rusttier_sdkui_pf_issue_preference_revision_exhausted
                        "preference_changed" -> R.string.rusttier_sdkui_pf_issue_preference_changed
                        "superseded" -> R.string.rusttier_sdkui_pf_issue_superseded
                        "request_pending" -> R.string.rusttier_sdkui_pf_issue_request_pending
                        "invalid_selection" -> R.string.rusttier_sdkui_pf_issue_invalid_selection
                        else -> return code
                    }
                    return appContext.getString(resId)
                }

                override fun portForwardInvalidRule(listenDisplay: String, targetDisplay: String): String =
                    appContext.getString(R.string.rusttier_sdkui_pf_err_invalid_rule, listenDisplay, targetDisplay)

                override val portForwardInvalidDrafts: String
                    get() = appContext.getString(R.string.rusttier_sdkui_pf_err_invalid_drafts)

                override val portForwardConflictDrafts: String
                    get() = appContext.getString(R.string.rusttier_sdkui_pf_err_conflict_drafts)

                override val portForwardChangedDrafts: String
                    get() = appContext.getString(R.string.rusttier_sdkui_pf_err_changed_drafts)

                override val portForwardNoEnabledRules: String
                    get() = appContext.getString(R.string.rusttier_sdkui_pf_err_no_enabled_rules)

                override fun startOnBootSubtitle(networkId: String, routeRevision: Long): String =
                    appContext.getString(R.string.rusttier_sdkui_boot_subtitle, networkId, routeRevision)

                override val startOnBootChanged: String
                    get() = appContext.getString(R.string.rusttier_sdkui_boot_err_changed)

                override val startOnBootInvalidTarget: String
                    get() = appContext.getString(R.string.rusttier_sdkui_boot_err_invalid_target)

                override val startOnBootTargetRequired: String
                    get() = appContext.getString(R.string.rusttier_sdkui_boot_err_target_required)

                override fun startOnBootIssue(issue: HostedBootAutoConnectStore.Issue): String =
                    appContext.getString(
                        when (issue) {
                            HostedBootAutoConnectStore.Issue.Corrupt -> R.string.rusttier_sdkui_boot_issue_corrupt
                            HostedBootAutoConnectStore.Issue.Unavailable ->
                                R.string.rusttier_sdkui_boot_issue_unavailable
                            HostedBootAutoConnectStore.Issue.RevisionExhausted ->
                                R.string.rusttier_sdkui_boot_issue_revision_exhausted
                        },
                    )

                override fun routeConflictReason(reason: RustTierAndroidRoutePlanner.ConflictReason): String =
                    appContext.getString(
                        when (reason) {
                            RustTierAndroidRoutePlanner.ConflictReason.DuplicatePhysicalAddress ->
                                R.string.rusttier_sdkui_route_conflict_duplicate_physical
                            RustTierAndroidRoutePlanner.ConflictReason.RustTierAddressInHostTransport ->
                                R.string.rusttier_sdkui_route_conflict_in_host_transport
                            RustTierAndroidRoutePlanner.ConflictReason.HostTransportAddressOnPhysicalLan ->
                                R.string.rusttier_sdkui_route_conflict_host_on_lan
                        },
                    )
            }
        }
    }
}
