package org.rusttier.android

/**
 * Optional synchronous evidence from the owner's existing protect and bind implementation.
 * Calls made outside the single requested light probe are ignored.
 */
object HostedMoonSocketStages {
    private val capture = ThreadLocal<IntArray>()

    @JvmStatic fun recordProtect(accepted: Boolean) {
        capture.get()?.let { if (it[0] == 0) it[0] = if (accepted) 1 else 2 }
    }

    @JvmStatic fun recordBind(accepted: Boolean) {
        capture.get()?.let { if (it[0] == 1 && it[1] == 0) it[1] = if (accepted) 1 else 2 }
    }

    internal fun observe(operation: () -> Boolean): Int {
        check(capture.get() == null)
        val evidence = IntArray(2)
        capture.set(evidence)
        try {
            val accepted = operation()
            return (if (accepted) 1 else 0) or (evidence[0] shl 1) or (evidence[1] shl 3)
        } finally {
            capture.remove()
        }
    }
}
