package org.rusttier.android.perapp

import android.content.pm.PackageManager

/** Android grants an entire UID. A reverse lookup must account for all its owners. */
@ConsistentCopyVisibility
data class PackageUidAudit internal constructor(
    val resolved: Map<String, Int>,
    val unresolved: Set<String>,
    val shared: Set<String>,
    val additionalOwners: Set<String>,
) {
    val verified: Boolean get() = unresolved.isEmpty() && additionalOwners.isEmpty()

    fun affectedBy(packageName: String?, uid: Int): Boolean =
        packageName in resolved || uid in resolved.values

    fun requireVerified(): PackageUidAudit {
        check(verified) { "Cannot verify all package UID owners" }
        return this
    }

    companion object {
        fun inspect(policy: PerAppPolicy, manager: PackageManager): PackageUidAudit = inspect(
            policy = policy,
            uidOf = { manager.getPackageUid(it, 0) },
            ownersOf = { manager.getPackagesForUid(it)?.toSet() },
        )

        internal fun inspect(
            policy: PerAppPolicy,
            uidOf: (String) -> Int?,
            ownersOf: (Int) -> Set<String>?,
        ): PackageUidAudit {
            val selected = policy.normalized().packages
            val resolved = mutableMapOf<String, Int>()
            val unresolved = sortedSetOf<String>()
            val shared = sortedSetOf<String>()
            val additional = sortedSetOf<String>()
            val owners = mutableMapOf<Int, Set<String>>()
            for (name in selected) {
                try {
                    val uid = uidOf(name)
                    if (uid == null || uid < 0) {
                        unresolved.add(name)
                        continue
                    }
                    val group = owners.getOrPut(uid) { ownersOf(uid).orEmpty() }
                    if (name !in group) {
                        unresolved.add(name)
                        continue
                    }
                    resolved[name] = uid
                    if (group.size > 1) {
                        shared.add(name)
                        additional.addAll(group - selected)
                    }
                } catch (_: Exception) {
                    unresolved.add(name)
                }
            }
            // The two lookups can straddle a package replacement.
            for ((uid, group) in owners) {
                if (group.any { it in selected && resolved[it] != uid }) {
                    unresolved.addAll(group.intersect(selected))
                }
            }
            return PackageUidAudit(resolved, unresolved, shared, additional)
        }
    }
}
