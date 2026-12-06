package ru.eloneal.remote.host

import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.abs
import kotlin.math.roundToInt

/**
 * Existing ERI1 input protocol, decoded inside independently pinned E2E TLS.
 *
 * The Android user must separately grant HostInputGrant for THIS request:
 * a valid Authority lease and encrypted channel alone are not sufficient
 * to inject input. Without the grant this remains a view-only session.
 *
 * Windows mouse down/move/up is translated to Android tap or one swipe
 * at release. Wheel is a bounded scroll gesture. Text input, remote
 * clipboard mutation and arbitrary key injection are NOT enabled here.
 */
internal class HostInputProtocol(
    private val channel: HostE2eServer,
    private val live: () -> Boolean,
    private val requestId: String,
) {
    private var receivedSeq = 0L
    private var sentSeq = 0L
    private var leftDown: Command? = null
    private var lastPointer: Command? = null
    private var dragStreaming = false
    private var pressedAtMs = 0L
    private var lastScrollAtMs = 0L

    init {
        require(channel.kind == HostProductDataTransport.Kind.INPUT)
        require(requestId.matches(Regex("[0-9a-f]{64}")))
    }

    fun run() {
        try {
            while (authorized()) {
                val command = readCommand()
                if (!authorized()) break
                when (command.kind) {
                    MONITOR_QUERY -> sendMonitorCatalog()
                    MONITOR_SELECT -> {
                        require(command.code == 1) { "Android has no such monitor" }
                        sendMonitorCatalog()
                    }
                    CLIPBOARD_POLL -> sendEmptyClipboard()
                    CLIPBOARD_TEXT -> {
                        readClipboardBytes() // never update the Android clipboard
                        if (!authorized()) break
                        sendEmptyClipboard()
                    }
                    MOVE, BUTTON, WHEEL, HWHEEL, KEY, RELEASE_ALL, ANDROID_NAV ->
                        handleRemoteInput(command)
                    else -> throw IOException("Unsupported E2E input command")
                }
            }
        } finally {
            leftDown = null
            lastPointer = null
            dragStreaming = false
            HostAccessibilityService.abortActiveGesture()
        }
        throw IOException("Android E2E input lease or consent withdrawn")
    }

    private fun authorized() = live() && ProjectionService.isCapturing
    private fun controlPermitted() =
        authorized() && HostInputGrant.permits(requestId)

    private data class Command(
        val width: Int,
        val height: Int,
        val x: Int,
        val y: Int,
        val kind: Int,
        val code: Int,
        val flags: Int,
        val value: Int,
        val monitor: Int,
    )

    private fun readCommand(): Command {
        val frame = channel.readProtected(LEN)
        require(frame.size == LEN && frame.copyOfRange(0, 4)
            .contentEquals(MAGIC)) { "Invalid E2E input frame" }
        val bb = ByteBuffer.wrap(frame).order(ByteOrder.BIG_ENDIAN)
        bb.position(4)
        val sequence = bb.long
        val width = bb.short.toInt() and 0xffff
        val height = bb.short.toInt() and 0xffff
        val x = bb.short.toInt() and 0xffff
        val y = bb.short.toInt() and 0xffff
        val kind = bb.get().toInt() and 0xff
        val code = bb.short.toInt() and 0xffff
        val flags = bb.get().toInt() and 0xff
        val value = bb.short.toInt()
        val monitor = bb.short.toInt() and 0xffff
        require(receivedSeq < Long.MAX_VALUE &&
            sequence == receivedSeq + 1 &&
            width in 2..3840 && height in 2..2160) {
            "Invalid E2E input sequence or dimensions"
        }
        val valid = when (kind) {
            MOVE -> monitor != 0 && x < width && y < height &&
                code == 0 && flags == 0 && value == 0
            BUTTON -> monitor != 0 && x < width && y < height &&
                code in 1..3 && flags <= 1 && value == 0
            WHEEL, HWHEEL -> monitor != 0 && x < width && y < height &&
                code == 0 && flags == 0 && value != 0
            KEY -> monitor != 0 && x == 0 && y == 0 &&
                code in 1..0x7f && flags <= 3 && value == 0
            RELEASE_ALL -> x == 0 && y == 0 &&
                code == 0 && flags == 0 && value == 0
            ANDROID_NAV -> monitor == 1 && width == 2 && height == 2 &&
                x == 0 && y == 0 && code in 1..3 &&
                flags == 0 && value == 0
            CLIPBOARD_POLL, CLIPBOARD_TEXT, MONITOR_QUERY ->
                monitor == 0 && x == 0 && y == 0 &&
                    code == 0 && flags == 0 && value == 0
            MONITOR_SELECT -> monitor == 0 && code != 0 &&
                x == 0 && y == 0 && flags == 0 && value == 0
            else -> false
        }
        require(valid) { "Invalid E2E input command fields" }
        receivedSeq = sequence
        return Command(width, height, x, y, kind, code, flags, value, monitor)
    }

    private fun handleRemoteInput(c: Command) {
        if (!controlPermitted()) {
            leftDown = null
            lastPointer = null
            dragStreaming = false
            return
        }
        if (c.kind == RELEASE_ALL) {
            leftDown = null
            lastPointer = null
            dragStreaming = false
            HostAccessibilityService.abortActiveGesture()
            return
        }
        // Never project coordinates from another monitor or old geometry
        // onto the current Android screen. Rotation needs its own remap.
        if (c.monitor != 1 ||
            (c.kind != KEY && c.kind != ANDROID_NAV &&
                (c.width != ProjectionService.captureWidth ||
                    c.height != ProjectionService.captureHeight))) {
            return
        }

        when (c.kind) {
            ANDROID_NAV -> {
                // Explicit per-session accessibility consent and active E2E
                // pairing have already been checked above. This never types.
                leftDown = null
                lastPointer = null
                dragStreaming = false
                HostAccessibilityService.abortActiveGesture()
                val action = when (c.code) {
                    1 -> "back"
                    2 -> "home"
                    3 -> "recents"
                    else -> return
                }
                HostAccessibilityService.navigate(requestId, action)
            }
            MOVE -> {
                if (leftDown != null) {
                    lastPointer = c
                    if (dragStreaming) {
                        val (x, y) = physical(c)
                        HostCaptureBridge.noteControlActivity(requestId)
                        HostAccessibilityService.dragMove(requestId, x, y)
                    }
                }
            }
            BUTTON -> handleButton(c)
            WHEEL, HWHEEL -> handleWheel(c)
            KEY -> {
                // Windows physical keyboard scan codes, not Android
                // key codes. Limited navigation only; no text/password
                // injection through Accessibility is attempted.
                if (c.flags and 1 == 0) {
                    when (c.code) {
                        0x01 -> HostAccessibilityService.navigate(requestId, "back") // Esc
                        0x5b, 0x5c -> if (c.flags and 2 != 0)
                            HostAccessibilityService.navigate(requestId, "home")
                        0x5d -> if (c.flags and 2 != 0)
                            HostAccessibilityService.navigate(requestId, "recents")
                    }
                }
            }
        }
    }

    private fun handleButton(c: Command) {
        if (c.code == 1) {
            if (c.flags == 1) {
                leftDown = c
                lastPointer = c
                pressedAtMs = SystemClock.elapsedRealtime()
                val (x, y) = physical(c)
                HostCaptureBridge.noteControlActivity(requestId)
                dragStreaming = HostAccessibilityService.dragStart(requestId, x, y)
                return
            }
            val down = leftDown ?: return
            leftDown = null
            val elapsed = (SystemClock.elapsedRealtime() - pressedAtMs)
                .coerceIn(70L, 550L)
            val (fromX, fromY) = physical(down)
            val (toX, toY) = physical(c)
            val moved = abs(c.x - down.x) + abs(c.y - down.y)
            HostCaptureBridge.noteControlActivity(requestId)
            if (dragStreaming) {
                HostAccessibilityService.dragEnd(requestId, toX, toY)
            } else if (moved <= 12) {
                HostAccessibilityService.tap(requestId, toX, toY)
            } else {
                HostAccessibilityService.swipe(
                    requestId, fromX, fromY, toX, toY, elapsed,
                )
            }
            dragStreaming = false
            lastPointer = null
        } else if (c.flags == 0) {
            // Android has no native mouse right/middle click. A released
            // right button means a long-press; middle means Home.
            if (c.code == 2) {
                val (x, y) = physical(c)
                HostCaptureBridge.noteControlActivity(requestId)
                HostAccessibilityService.longTap(requestId, x, y)
            } else if (c.code == 3) {
                HostCaptureBridge.noteControlActivity(requestId)
                HostAccessibilityService.navigate(requestId, "home")
            }
        }
    }

    private fun handleWheel(c: Command) {
        val now = SystemClock.elapsedRealtime()
        if (now - lastScrollAtMs < 75L) return
        lastScrollAtMs = now
        val (x, y) = physical(c)
        val screenW = ProjectionService.physicalDisplayWidth
        val screenH = ProjectionService.physicalDisplayHeight
        if (screenW < 2 || screenH < 2) return
        HostCaptureBridge.noteControlActivity(requestId)
        val step = (abs(c.value) / 120.0).coerceIn(0.5, 2.0)
        if (c.kind == WHEEL) {
            val distance = (screenH * 0.22 * step).toFloat()
            val direction = if (c.value > 0) 1 else -1
            val from = (y - direction * distance / 2).coerceIn(2f, screenH - 2f)
            val to = (y + direction * distance / 2).coerceIn(2f, screenH - 2f)
            HostAccessibilityService.scroll(requestId, x, from, x, to)
        } else {
            val distance = (screenW * 0.28 * step).toFloat()
            val direction = if (c.value > 0) -1 else 1
            val from = (x - direction * distance / 2).coerceIn(2f, screenW - 2f)
            val to = (x + direction * distance / 2).coerceIn(2f, screenW - 2f)
            HostAccessibilityService.scroll(requestId, from, y, to, y)
        }
    }

    private fun physical(c: Command): Pair<Float, Float> {
        val width = ProjectionService.physicalDisplayWidth
        val height = ProjectionService.physicalDisplayHeight
        require(width >= 2 && height >= 2)
        return Pair(
            ((c.x + 0.5) * width / c.width).toFloat().coerceIn(1f, width - 1f),
            ((c.y + 0.5) * height / c.height).toFloat().coerceIn(1f, height - 1f),
        )
    }

    private fun sendMonitorCatalog() {
        require(authorized()) { "Host input authorization was withdrawn" }
        val width = ProjectionService.captureWidth
        val height = ProjectionService.captureHeight
        require(width in 2..3840 && height in 2..2160 &&
            width % 2 == 0 && height % 2 == 0) {
            "No active Android projection geometry"
        }
        val screen = JSONObject()
            .put("id", 1)
            .put("name", "Android display")
            .put("width", width)
            .put("height", height)
            .put("left", 0)
            .put("top", 0)
            .put("primary", true)
            .put("rotation", 0)
        val data = JSONObject()
            .put("selected", 1)
            .put("screens", JSONArray().put(screen))
            .toString().toByteArray(Charsets.UTF_8)
        require(data.isNotEmpty() && data.size <= 16_384)
        sendFrame(MONITOR_CATALOG, byteArrayOf(
            (data.size ushr 24).toByte(), (data.size ushr 16).toByte(),
            (data.size ushr 8).toByte(), data.size.toByte(),
        ) + data)
    }

    private fun sendEmptyClipboard() {
        require(authorized())
        sendFrame(CLIPBOARD_POLL, ByteArray(0))
    }

    private fun readClipboardBytes() {
        require(authorized())
        val header = channel.readProtected(4)
        val count = ByteBuffer.wrap(header).order(ByteOrder.BIG_ENDIAN)
            .int.toLong() and 0xffffffffL
        require(count <= 256L * 1024L) { "Oversized E2E clipboard payload" }
        var remaining = count.toInt()
        while (remaining > 0) {
            require(authorized())
            val take = minOf(remaining, 4096)
            channel.readProtected(take).fill(0)
            remaining -= take
        }
    }

    private fun sendFrame(kind: Int, extra: ByteArray) {
        require(authorized())
        require(sentSeq < Long.MAX_VALUE) { "Input response sequence exhausted" }
        sentSeq += 1
        val bytes = ByteBuffer.allocate(LEN + extra.size).order(ByteOrder.BIG_ENDIAN)
        bytes.put(MAGIC)
        bytes.putLong(sentSeq)
        bytes.putShort(2)
        bytes.putShort(2)
        bytes.putShort(0)
        bytes.putShort(0)
        bytes.put(kind.toByte())
        bytes.putShort(0)
        bytes.put(0)
        bytes.putShort(0)
        bytes.putShort(0)
        bytes.put(extra)
        require(authorized())
        channel.sendProtectedInputReply(bytes.array())
    }

    companion object {
        private const val LEN = 28
        private val MAGIC = "ERI1".toByteArray(Charsets.US_ASCII)
        private const val MOVE = 1
        private const val BUTTON = 2
        private const val WHEEL = 3
        private const val HWHEEL = 4
        private const val KEY = 5
        private const val RELEASE_ALL = 6
        private const val CLIPBOARD_POLL = 7
        private const val CLIPBOARD_TEXT = 8
        private const val MONITOR_SELECT = 9
        private const val MONITOR_QUERY = 10
        private const val MONITOR_CATALOG = 11
        private const val ANDROID_NAV = 12
    }
}
