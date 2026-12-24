// Pure-Kotlin header validation for signed .moon files before daemon upload.
package org.rusttier.android

internal object MoonBinaryInspector {
    private const val TYPE_MOON = 127
    private const val MIN_HEADER_BYTES = 178
    private const val MAX_WORLD_BYTES = 16_384
    private const val ROOT_COUNT_OFFSET = 177
    private const val MAX_ROOTS = 4

    fun inspectWorldId(bytes: ByteArray): String? {
        if (bytes.size !in MIN_HEADER_BYTES..MAX_WORLD_BYTES) return null
        if ((bytes[0].toInt() and 0xff) != TYPE_MOON) return null
        var worldId = 0UL
        for (index in 1..8) {
            worldId = (worldId shl 8) or (bytes[index].toUByte().toULong())
        }
        if (worldId == 0UL) return null
        val rootCount = bytes[ROOT_COUNT_OFFSET].toInt() and 0xff
        if (rootCount !in 1..MAX_ROOTS) return null
        return worldId.toString(16).padStart(16, '0')
    }
}
