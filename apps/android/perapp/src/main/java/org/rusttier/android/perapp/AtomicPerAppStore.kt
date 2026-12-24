// Atomic file store avoiding SharedPreferences cross-process caching for VPN services.
package org.rusttier.android.perapp

import android.content.Context
import java.io.File
import java.io.IOException
import org.json.JSONObject

class AtomicPerAppStore(private val file: File) {
    fun load(): PerAppPolicy {
        if (!file.isFile) return PerAppPolicy()
        return runCatching {
            PerAppPolicy.fromJson(JSONObject(file.readText(Charsets.UTF_8)))
        }.getOrDefault(PerAppPolicy())
    }

    fun save(policy: PerAppPolicy) {
        val canonical = policy.normalized()
        val parent = file.parentFile
        if (parent != null && !parent.isDirectory && !parent.mkdirs()) {
            throw IOException("Cannot create directory $parent")
        }
        val temp = File(file.path + ".tmp")
        try {
            temp.writeText(canonical.toJson().toString(), Charsets.UTF_8)
            if (!temp.renameTo(file)) {
                throw IOException("Cannot atomically replace $file")
            }
        } finally {
            temp.delete()
        }
    }

    companion object {
        const val DEFAULT_FILE_NAME = "per_app_routing.json"

        fun default(context: Context): AtomicPerAppStore =
            AtomicPerAppStore(File(context.applicationContext.noBackupFilesDir, DEFAULT_FILE_NAME))
    }
}
