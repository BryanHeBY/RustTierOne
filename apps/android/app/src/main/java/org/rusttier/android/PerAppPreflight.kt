package org.rusttier.android

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.rusttier.android.perapp.PackageUidAudit
import org.rusttier.android.perapp.PerAppPolicy
import org.rusttier.android.ui.PerAppSelectionInspection
import org.rusttier.android.ui.R as UiR

/** Both APKs check the current Android user. The daemon resolves its other user profiles. */
internal suspend fun inspectPerApp(context: Context, policy: PerAppPolicy): PerAppSelectionInspection =
    withContext(Dispatchers.IO) {
        val audit = PackageUidAudit.inspect(policy, context.packageManager)
        val error = when {
            audit.unresolved.isNotEmpty() -> context.getString(
                UiR.string.rusttier_perapp_uid_unverified,
                audit.unresolved.take(3).joinToString(),
            )
            audit.additionalOwners.isNotEmpty() -> context.getString(
                UiR.string.rusttier_perapp_uid_owners,
                audit.additionalOwners.take(3).joinToString(),
            )
            else -> null
        }
        PerAppSelectionInspection(
            unresolvedPackages = audit.unresolved.toList(),
            sharedUidPackages = audit.shared.toList(),
            lastError = error,
        )
    }
