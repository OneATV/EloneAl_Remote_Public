package ru.eloneal.remote.host

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.graphics.Path
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.accessibility.AccessibilityEvent

/**
 * Dispatches only consented ERI1 input onto Android's Accessibility main
 * thread. No accessibility-node reading, text capture or root privileges.
 *
 * One continued gesture represents a held Windows left button. Movement
 * targets are coalesced while a stroke is in progress, rather than
 * queueing hundreds of slow, mutually cancelling Android gestures.
 */
class HostAccessibilityService : AccessibilityService() {
    companion object {
        @Volatile private var connected: HostAccessibilityService? = null
        private val main = Handler(Looper.getMainLooper())
        private val moveLock = Any()
        private var pendingMove: Move? = null
        private var moveScheduled = false

        private data class Move(val requestId: String, val x: Float, val y: Float)

        fun isEnabled(): Boolean = connected != null

        private fun submit(
            requestId: String,
            operation: HostAccessibilityService.() -> Unit,
        ): Boolean {
            val current = connected ?: return false
            if (!HostInputGrant.permits(requestId)) return false
            return main.post {
                if (connected === current && HostInputGrant.permits(requestId)) {
                    current.operation()
                }
            }
        }

        fun tap(requestId: String, x: Float, y: Float): Boolean =
            submit(requestId) { oneShot(x, y, x, y, 50L) }

        fun longTap(requestId: String, x: Float, y: Float): Boolean =
            submit(requestId) { oneShot(x, y, x, y, 500L) }

        /** Used for simple non-held gestures, not a series of drag moves. */
        fun swipe(
            requestId: String,
            fromX: Float, fromY: Float, toX: Float, toY: Float,
            durationMs: Long,
        ): Boolean {
            if (durationMs !in 60L..1200L) return false
            return submit(requestId) {
                oneShot(fromX, fromY, toX, toY, durationMs)
            }
        }

        fun dragStart(requestId: String, x: Float, y: Float): Boolean =
            submit(requestId) { beginDrag(requestId, x, y) }

        /** Keep only the most recent pointer location awaiting the UI loop. */
        fun dragMove(requestId: String, x: Float, y: Float): Boolean {
            if (!HostInputGrant.permits(requestId)) return false
            synchronized(moveLock) {
                pendingMove = Move(requestId, x, y)
                if (!moveScheduled) {
                    moveScheduled = true
                    main.post {
                        val latest = synchronized(moveLock) {
                            moveScheduled = false
                            pendingMove.also { pendingMove = null }
                        }
                        val active = connected
                        if (latest != null && active != null &&
                            HostInputGrant.permits(latest.requestId)) {
                            active.updateDrag(latest.requestId, latest.x, latest.y)
                        }
                    }
                }
            }
            return true
        }

        fun dragEnd(requestId: String, x: Float, y: Float): Boolean =
            submit(requestId) { finishDrag(requestId, x, y) }

        /**
         * Wheel moves are coalesced to the newest pending scroll. A new
         * dispatchGesture would cancel the active one; wait for its callback.
         */
        fun scroll(
            requestId: String,
            fromX: Float, fromY: Float, toX: Float, toY: Float,
        ): Boolean = submit(requestId) {
            queueScroll(Scroll(requestId, fromX, fromY, toX, toY))
        }

        fun navigate(requestId: String, action: String): Boolean {
            val androidAction = when (action) {
                "back" -> GLOBAL_ACTION_BACK
                "home" -> GLOBAL_ACTION_HOME
                "recents" -> GLOBAL_ACTION_RECENTS
                else -> return false
            }
            return submit(requestId) {
                pendingScroll = null
                performGlobalAction(androidAction)
            }
        }

        /** End any held remote finger when the input grant is withdrawn. */
        fun abortActiveGesture() {
            main.post {
                connected?.releaseHeldGesture()
            }
        }
    }

    private data class Scroll(
        val requestId: String,
        val x0: Float, val y0: Float,
        val x1: Float, val y1: Float,
    )

    private class Held(
        val requestId: String,
        var stroke: GestureDescription.StrokeDescription,
        var x: Float,
        var y: Float,
    ) {
        var targetX = x
        var targetY = y
        var dispatching = true
        var ending = false
        var lastUpdate = SystemClock.elapsedRealtime()
    }

    private var held: Held? = null
    private var scrollBusy = false
    private var pendingScroll: Scroll? = null

    override fun onServiceConnected() {
        super.onServiceConnected()
        connected = this
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        // No UI elements, text, or activity content are inspected.
    }

    override fun onInterrupt() {
        HostInputGrant.revoke()
        releaseHeldGesture()
    }

    override fun onDestroy() {
        if (connected === this) connected = null
        HostInputGrant.revoke()
        releaseHeldGesture()
        super.onDestroy()
    }

    private fun validPoint(x: Float, y: Float): Boolean =
        x.isFinite() && y.isFinite() && x >= 0f && y >= 0f &&
            x < ProjectionService.physicalDisplayWidth &&
            y < ProjectionService.physicalDisplayHeight

    private fun path(fromX: Float, fromY: Float, toX: Float, toY: Float): Path =
        Path().apply {
            moveTo(fromX, fromY)
            lineTo(toX, toY)
        }

    private fun oneShot(
        fromX: Float, fromY: Float, toX: Float, toY: Float, duration: Long,
    ) {
        if (!validPoint(fromX, fromY) || !validPoint(toX, toY) || held != null) return
        val stroke = GestureDescription.StrokeDescription(
            path(fromX, fromY, toX, toY), 0L, duration,
        )
        dispatchGesture(GestureDescription.Builder().addStroke(stroke).build(), null, null)
    }

    private fun beginDrag(requestId: String, x: Float, y: Float) {
        if (!validPoint(x, y) || held != null) return
        val stroke = GestureDescription.StrokeDescription(
            path(x, y, x, y), 0L, 50L, true,
        )
        val state = Held(requestId, stroke, x, y)
        held = state
        dispatchHeld(state, stroke, true)
        main.postDelayed(object : Runnable {
            override fun run() {
                if (held !== state) return
                if (SystemClock.elapsedRealtime() - state.lastUpdate > 2_000L ||
                    !HostInputGrant.permits(requestId)) {
                    state.ending = true
                    state.targetX = state.x
                    state.targetY = state.y
                    pumpHeld(state)
                } else {
                    main.postDelayed(this, 500L)
                }
            }
        }, 500L)
    }

    private fun updateDrag(requestId: String, x: Float, y: Float) {
        val state = held ?: return
        if (state.requestId != requestId || state.ending ||
            !validPoint(x, y)) return
        state.targetX = x
        state.targetY = y
        state.lastUpdate = SystemClock.elapsedRealtime()
        pumpHeld(state)
    }

    private fun finishDrag(requestId: String, x: Float, y: Float) {
        val state = held ?: return
        if (state.requestId != requestId) return
        if (validPoint(x, y)) {
            state.targetX = x
            state.targetY = y
        }
        state.lastUpdate = SystemClock.elapsedRealtime()
        state.ending = true
        pumpHeld(state)
    }

    private fun releaseHeldGesture() {
        val state = held ?: return
        state.ending = true
        // Never move a remote finger after user consent was revoked.
        state.targetX = state.x
        state.targetY = state.y
        pumpHeld(state)
        pendingScroll = null
    }

    private fun pumpHeld(state: Held) {
        if (held !== state || state.dispatching) return
        val canMove = HostInputGrant.permits(state.requestId)
        if (!canMove) {
            state.ending = true
            state.targetX = state.x
            state.targetY = state.y
        }
        if (!state.ending && state.x == state.targetX && state.y == state.targetY) return
        val ending = state.ending
        val next = state.stroke.continueStroke(
            path(state.x, state.y, state.targetX, state.targetY),
            0L,
            if (ending) 40L else 65L,
            !ending,
        )
        state.stroke = next
        state.x = state.targetX
        state.y = state.targetY
        state.dispatching = true
        dispatchHeld(state, next, !ending)
    }

    private fun dispatchHeld(
        state: Held,
        stroke: GestureDescription.StrokeDescription,
        continuing: Boolean,
    ) {
        val gesture = GestureDescription.Builder().addStroke(stroke).build()
        val accepted = dispatchGesture(gesture,
            object : GestureResultCallback() {
                override fun onCompleted(gestureDescription: GestureDescription?) {
                    if (held !== state) return
                    state.dispatching = false
                    if (continuing) pumpHeld(state) else held = null
                }

                override fun onCancelled(gestureDescription: GestureDescription?) {
                    if (held === state) held = null
                }
            }, null)
        if (!accepted && held === state) held = null
    }

    private fun queueScroll(next: Scroll) {
        if (!validPoint(next.x0, next.y0) ||
            !validPoint(next.x1, next.y1) || held != null) return
        if (scrollBusy) {
            pendingScroll = next
            return
        }
        dispatchScroll(next)
    }

    private fun dispatchScroll(item: Scroll) {
        if (!HostInputGrant.permits(item.requestId) || held != null) return
        val stroke = GestureDescription.StrokeDescription(
            path(item.x0, item.y0, item.x1, item.y1), 0L, 135L,
        )
        scrollBusy = true
        val callback = object : GestureResultCallback() {
            private fun complete() {
                scrollBusy = false
                val next = pendingScroll
                pendingScroll = null
                if (next != null && held == null) dispatchScroll(next)
            }
            override fun onCompleted(gestureDescription: GestureDescription?) = complete()
            override fun onCancelled(gestureDescription: GestureDescription?) = complete()
        }
        if (!dispatchGesture(
            GestureDescription.Builder().addStroke(stroke).build(), callback, null,
        )) {
            scrollBusy = false
            pendingScroll = null
        }
    }
}
