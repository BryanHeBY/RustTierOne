// Serialize speed-test execution and prevent cancelled or superseded queued tasks from connecting.
package org.rusttier.android

import java.io.Closeable
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicReference

internal class SpeedTaskCoordinator<S : Closeable>(
    private val executor: Executor,
) {
    private val activeToken = AtomicReference<String?>(null)
    private val activeHandle = AtomicReference<S?>(null)

    fun start(
        token: String,
        run: (isCurrent: () -> Boolean, onHandleOpened: (S) -> Boolean) -> Unit,
    ) {
        cancel()
        activeToken.set(token)
        executor.execute {
            if (activeToken.get() != token) return@execute
            var opened: S? = null
            try {
                run(
                    { activeToken.get() == token },
                    { handle ->
                        opened = handle
                        activeHandle.set(handle)
                        if (activeToken.get() != token) {
                            activeHandle.compareAndSet(handle, null)
                            false
                        } else {
                            true
                        }
                    },
                )
            } finally {
                opened?.let { activeHandle.compareAndSet(it, null) }
                activeToken.compareAndSet(token, null)
            }
        }
    }

    fun isActive(token: String): Boolean = activeToken.get() == token

    fun cancel() {
        activeToken.set(null)
        activeHandle.getAndSet(null)?.let { handle ->
            runCatching { handle.close() }
        }
    }
}
