// Persist the local responder policy independently from VPN profile selections.
package org.rusttier.android

import android.content.Context

internal object PeerSpeedResponderPreference {
    const val FILE = "peer-speed"
    private const val KEY = "respond-to-peer-speed-tests"

    fun load(context: Context): Boolean =
        context.getSharedPreferences(FILE, Context.MODE_PRIVATE).getBoolean(KEY, true)

    fun save(context: Context, enabled: Boolean) {
        context.getSharedPreferences(FILE, Context.MODE_PRIVATE).edit().putBoolean(KEY, enabled).apply()
    }
}
