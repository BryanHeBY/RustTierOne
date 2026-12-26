package org.rusttier.android.ui

import org.rusttier.android.perapp.PerAppPickerState

/** Do not dismiss a draft until an independent read confirms persistence. */
internal suspend fun savePerAppDraft(
    host: RustTierPerAppHost,
    draft: PerAppPickerState,
    mismatchMessage: String,
): PerAppRuntimeSummary {
    val target = draft.toPolicy()
    host.savePolicy(target).getOrThrow()
    val saved = host.loadSummary()
    check(saved.supported && !saved.loadFailed && saved.policy == target && saved.lastError == null) {
        saved.lastError ?: mismatchMessage
    }
    return saved
}
