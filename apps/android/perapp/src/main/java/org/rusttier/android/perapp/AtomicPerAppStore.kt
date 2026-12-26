// Atomic file store avoiding SharedPreferences cross-process caching for VPN services.
package org.rusttier.android.perapp

import android.content.Context
import com.google.gson.Strictness
import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.io.StringReader
import org.json.JSONArray
import org.json.JSONObject

sealed interface PolicyRead {
    data object Missing : PolicyRead
    data class Valid(val policy: PerAppPolicy) : PolicyRead
    data object Corrupt : PolicyRead
    data object Unavailable : PolicyRead

    fun requirePolicy(): PerAppPolicy = when (this) {
        Missing -> PerAppPolicy()
        is Valid -> policy
        Corrupt -> throw IOException("Invalid per-app routing file")
        Unavailable -> throw IOException("Cannot read per-app routing file")
    }
}

class AtomicPerAppStore(file: File) {
    private val file = file.absoluteFile

    /** Only a confirmed absent entry means a new installation with no filter. */
    fun read(): PolicyRead {
        val bytes = try {
            if (!file.isFile) {
                val entries = file.parentFile?.list() ?: return PolicyRead.Unavailable
                return if (file.name in entries) PolicyRead.Unavailable else PolicyRead.Missing
            }
            file.inputStream().use { input ->
                val size = file.length()
                if (size > MAX_BYTES) return PolicyRead.Corrupt
                val data = ByteArray(size.toInt())
                var offset = 0
                while (offset < data.size) {
                    val count = input.read(data, offset, data.size - offset)
                    if (count < 0) return PolicyRead.Unavailable
                    offset += count
                }
                if (input.read() != -1) return PolicyRead.Unavailable
                data
            }
        } catch (_: IOException) {
            return PolicyRead.Unavailable
        } catch (_: SecurityException) {
            return PolicyRead.Unavailable
        }
        return try {
            PolicyRead.Valid(decode(bytes.decodeToString(throwOnInvalidSequence = true)))
        } catch (_: Exception) {
            PolicyRead.Corrupt
        }
    }

    /** Compatibility entry point. Never replace unreadable policy with all-app routing. */
    fun load(): PerAppPolicy = read().requirePolicy()

    fun save(policy: PerAppPolicy) = write(policy.normalized(), reset = false)

    /** Only call after the user explicitly confirms discarding a damaged policy. */
    fun resetCorruptPolicy() = write(PerAppPolicy(), reset = true)

    private fun write(policy: PerAppPolicy, reset: Boolean) = synchronized(writes) {
        val parent = file.parentFile ?: throw IOException("Missing per-app directory")
        if (!parent.isDirectory && !parent.mkdirs()) throw IOException("Cannot create per-app directory")
        RandomAccessFile(File(parent, "${file.name}.lock"), "rw").use { lock ->
            lock.channel.lock().use {
                val current = read()
                if (reset) {
                    check(current == PolicyRead.Corrupt) { "Policy changed, reload before resetting" }
                } else {
                    current.requirePolicy()
                }
                val temp = File.createTempFile("perapp-", ".tmp", parent)
                try {
                    temp.outputStream().use { stream ->
                        stream.write(policy.toJson().toString().toByteArray())
                        stream.fd.sync()
                    }
                    if (!temp.renameTo(file)) throw IOException("Cannot replace per-app policy")
                    if (read() != PolicyRead.Valid(policy)) throw IOException("Per-app readback failed")
                } finally {
                    temp.delete()
                }
            }
        }
    }

    companion object {
        private val writes = Any()
        private const val MAX_BYTES = 2 * 1024 * 1024
        const val DEFAULT_FILE_NAME = "per_app_routing.json"

        // Original unversioned schema from 28c3e63. Do not guess at later or foreign formats.
        private fun decode(text: String): PerAppPolicy = JsonReader(StringReader(text)).use { reader ->
            reader.strictness = Strictness.STRICT
            val json = JSONObject()
            reader.beginObject()
            while (reader.hasNext()) {
                val name = reader.nextName()
                require(!json.has(name))
                when (name) {
                    "mode" -> {
                        require(reader.peek() == JsonToken.STRING)
                        json.put(name, reader.nextString())
                    }
                    "packages" -> {
                        val packages = JSONArray()
                        reader.beginArray()
                        while (reader.hasNext()) {
                            require(packages.length() < PerAppPolicy.MAX_PACKAGES && reader.peek() == JsonToken.STRING)
                            packages.put(reader.nextString())
                        }
                        reader.endArray()
                        json.put(name, packages)
                    }
                    "includeRoot", "allUsers" -> json.put(name, reader.nextBoolean())
                    else -> error("Unknown policy field")
                }
            }
            reader.endObject()
            require(reader.peek() == JsonToken.END_DOCUMENT)
            PerAppPolicy.fromJson(json)
        }

        fun default(context: Context): AtomicPerAppStore =
            AtomicPerAppStore(File(context.applicationContext.noBackupFilesDir, DEFAULT_FILE_NAME))
    }
}
