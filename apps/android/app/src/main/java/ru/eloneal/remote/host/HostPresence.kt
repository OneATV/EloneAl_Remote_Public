package ru.eloneal.remote.host

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Base64
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.json.JSONObject
import java.net.URI
import java.net.Proxy
import java.util.concurrent.TimeUnit

/**
 * Receiving-only authenticated signaling, following the existing
 * eloneal-consent-v1 protocol. An explicit local Host decision can send
 * ACCEPT only after separate Authority Join and active screen permission.
 * Relay acceptance is never treated as an E2E authorization.
 *
 * The connection runs only while the host screen is foreground/visible.
 */
internal class HostPresence(context: Context, private val callbacks: Callbacks) {
    data class PendingRequest(
        val requestId: String,
        val requesterId: String,
        val expiresAtElapsedMs: Long,
    )

    interface Callbacks {
        fun onStatus(status: String)
        fun onPending(request: PendingRequest?)
        fun onAccepted(requestId: String)
        fun onEnded(requestId: String, reason: String)
    }
    private data class Invitation(val id: String, val requester: String, val deadline: Long)
    private enum class Phase { CONNECTING, CHALLENGE, AUTHENTICATED, AWAITING_ACK }
    private val identity = HostIdentity(context.applicationContext)
    private val handler = Handler(Looper.getMainLooper())
    private val client = OkHttpClient.Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.SECONDS)
        .proxy(Proxy.NO_PROXY)
        .build()
    private var running = false
    private var origin = ""
    private var localId = ""
    private var socket: WebSocket? = null
    private var phase = Phase.CONNECTING
    private var seq = 0L
    private var sent = 0L
    private var action: String? = null
    private var cursor = ""
    private var pending: Invitation? = null
    private var decline: String? = null
    private var accept: String? = null
    private var end: String? = null
    private var active: String? = null
    private var actionType: String? = null
    private var tick: Runnable? = null
    private var retry: Runnable? = null
    private var delaySeconds = 2L

    fun start(relay: String, registeredId: String) {
        require(Looper.myLooper() == Looper.getMainLooper())
        require(relay == RelaySettings.canonicalOrigin(relay) && validDevice(registeredId))
        stop()
        running = true
        origin = relay
        localId = registeredId
        delaySeconds = 2
        connect()
    }

    fun stop() {
        require(Looper.myLooper() == Looper.getMainLooper())
        running = false
        active?.let { callbacks.onEnded(it, "Relay presence stopped") }
        tick?.let { handler.removeCallbacks(it) }
        retry?.let { handler.removeCallbacks(it) }
        tick = null
        retry = null
        socket?.cancel()
        socket = null
        reset()
        callbacks.onPending(null)
        callbacks.onStatus("Relay: offline (foreground-only host)")
    }

    /** User-local action: only decline a matching, unexpired request. */
    fun declinePending(): Boolean {
        require(Looper.myLooper() == Looper.getMainLooper())
        val invite = pending ?: return false
        if (!running || socket == null || phase !in
            setOf(Phase.AUTHENTICATED, Phase.AWAITING_ACK) ||
            SystemClock.elapsedRealtime() >= invite.deadline || decline != null
        ) return false
        accept = null // Withdrawal takes precedence over an unsent ACCEPT.
        decline = invite.id
        callbacks.onStatus("Declining incoming request...")
        return true
    }

    /** Called only after an exact attended, mTLS-authenticated Host Join. */
    fun acceptPending(requestId: String): Boolean {
        require(Looper.myLooper() == Looper.getMainLooper())
        val invite = pending ?: return false
        if (!running || socket == null || phase !in
            setOf(Phase.AUTHENTICATED, Phase.AWAITING_ACK) ||
            active != null || accept != null || decline != null ||
            requestId != invite.id || SystemClock.elapsedRealtime() >= invite.deadline) return false
        accept = requestId
        callbacks.onStatus("Relay: sending attended acceptance...")
        // A pending poll must finish before the next sequenced command.
        if (phase == Phase.AUTHENTICATED) {
            socket?.let { nextTick(it, urgent = true) }
        }
        return true
    }

    /** Locally withdrawn: immediately signal an end for this accepted pair. */
    fun endActive(): Boolean {
        require(Looper.myLooper() == Looper.getMainLooper())
        val id = active ?: return false
        if (!running || socket == null) return false
        end = id
        callbacks.onStatus("Relay: ending active invitation...")
        if (phase == Phase.AUTHENTICATED) socket?.let { nextTick(it, urgent = true) }
        return true
    }

    private fun connect() {
        if (!running) return
        reset()
        callbacks.onPending(null)
        callbacks.onStatus("Relay: connecting...")
        phase = Phase.CONNECTING
        val uri = URI(origin)
        val address = "wss://" + uri.host +
            if (uri.port < 0) "/v1/devices/connect" else ":" + uri.port + "/v1/devices/connect"
        val request = Request.Builder().url(address)
            .header("Sec-WebSocket-Protocol", PROTOCOL).build()
        socket = client.newWebSocket(request, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                handler.post {
                    if (webSocket !== socket || !running) return@post
                    if (response.header("Sec-WebSocket-Protocol") != PROTOCOL)
                        fail(webSocket, "Relay WebSocket subprotocol mismatch", false)
                    else phase = Phase.CHALLENGE
                }
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                handler.post {
                    if (webSocket !== socket || !running) return@post
                    try {
                        require(text.toByteArray(Charsets.UTF_8).size <= 2048) {
                            "Oversized Relay signaling frame"
                        }
                        val frame = JSONObject(text)
                        when (phase) {
                            Phase.CHALLENGE -> handleChallenge(webSocket, frame)
                            Phase.AUTHENTICATED -> handleAuthentication(webSocket, frame)
                            Phase.AWAITING_ACK -> handleAck(webSocket, frame)
                            else -> error("Unexpected Relay signaling message")
                        }
                    } catch (e: Exception) {
                        fail(webSocket, "Relay protocol error: " +
                            (e.message ?: "invalid response"), false)
                    }
                }
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                handler.post { if (webSocket === socket) fail(webSocket, "Relay closed", true) }
            }
            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                handler.post { if (webSocket === socket) fail(webSocket, "Relay closed", true) }
            }
            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                handler.post {
                    if (webSocket === socket) fail(
                        webSocket,
                        if (response != null) "Relay HTTP " + response.code
                        else "Relay network unavailable",
                        response == null || response.code == 429 || response.code == 503,
                    )
                }
            }
        })
    }

    private fun handleChallenge(ws: WebSocket, frame: JSONObject) {
        expectFields(frame, "type", "server_identity", "nonce")
        require(frame.getString("type") == "challenge")
        val host = URI(origin).host
        require(frame.getString("server_identity") == host) { "Unexpected Relay identity" }
        val nonce = frame.getString("nonce")
        require(canonicalBase64(nonce, 32)) { "Invalid Relay challenge" }
        val proof = identity.withRegistrationKey { key ->
            val publicKey = base64Url(key.generatePublicKey().encoded)
            val signed = listOf(
                "EloneAl-Remote/consent-pilot/v1", host, nonce, publicKey,
            ).joinToString("\n").toByteArray(Charsets.UTF_8)
            val signer = Ed25519Signer()
            signer.init(true, key)
            signer.update(signed, 0, signed.size)
            JSONObject().put("type", "proof")
                .put("public_key", publicKey)
                .put("signature", base64Url(signer.generateSignature()))
        }
        check(ws.send(proof.toString())) { "Could not send device proof" }
        phase = Phase.AUTHENTICATED
    }

    private fun handleAuthentication(ws: WebSocket, frame: JSONObject) {
        expectFields(frame, "type", "device_id", "heartbeat_seconds")
        require(frame.getString("type") == "authenticated" &&
            frame.getString("device_id") == localId &&
            frame.getLong("heartbeat_seconds") == 5L
        ) { "Relay authenticated a different ID" }
        callbacks.onStatus("Relay: online (signaling only)")
        delaySeconds = 2L
        nextTick(ws)
    }

    private fun nextTick(ws: WebSocket, urgent: Boolean = false) {
        tick?.let { handler.removeCallbacks(it) }
        val runnable = Runnable {
            tick = null
            if (!running || ws !== socket || phase != Phase.AUTHENTICATED) return@Runnable
            if (seq == Long.MAX_VALUE) {
                fail(ws, "Relay sequence exhausted", false)
                return@Runnable
            }
            seq += 1
            val invite = pending
            val validPending = invite?.takeIf {
                SystemClock.elapsedRealtime() < it.deadline
            }
            val toEnd = end?.takeIf { active == it }
            val toAccept = accept?.takeIf { validPending?.id == it }
            val toDecline = decline?.takeIf { validPending?.id == it }
            actionType = when {
                toEnd != null -> "end"
                toAccept != null -> "accepted"
                toDecline != null -> "declined"
                else -> null
            }
            action = toEnd ?: toAccept ?: toDecline
            end = null
            accept = null
            decline = null
            val frame = when (actionType) {
                "end" -> JSONObject().put("type", "end").put("seq", seq)
                    .put("request_id", action)
                "accepted", "declined" -> JSONObject().put("type", "decide")
                    .put("seq", seq).put("request_id", action)
                    .put("decision", actionType)
                else -> JSONObject().put("type", "poll").put("seq", seq).put("after", cursor)
            }
            sent = SystemClock.elapsedRealtime()
            phase = Phase.AWAITING_ACK
            if (!ws.send(frame.toString())) fail(ws, "Relay send failed", true)
        }
        tick = runnable
        handler.postDelayed(runnable, if (urgent) 0 else 5_000)
    }

    private fun handleAck(ws: WebSocket, frame: JSONObject) {
        expectFields(frame, "type", "seq", "result", "request_id",
            "pending", "terminal", "next_after")
        require(frame.getString("type") == "ack" && frame.getLong("seq") == seq)
        val result = frame.getString("result")
        require(result in RESULTS)
        val id = frame.getString("request_id")
        val completedAction = action
        val completedType = actionType
        if (completedAction == null) require(result == "ok" && id.isEmpty())
        else require((result == "ok" && id == completedAction) ||
            (result != "ok" && id.isEmpty()))
        // Emit accepted BEFORE pending becomes null. MainActivity must
        // preserve the Authority Join when Relay transitions the invitation.
        if (completedType == "accepted" && completedAction != null) {
            if (result == "ok") {
                require(active == null)
                active = completedAction
                callbacks.onAccepted(completedAction)
            } else {
                callbacks.onEnded(completedAction, "Relay acceptance refused: $result")
            }
        }
        val terminal = frame.getJSONArray("terminal")
        require(terminal.length() <= 4)
        var previous = if (action == null) cursor else ""
        for (i in 0 until terminal.length()) {
            val item = terminal.getJSONObject(i)
            val eventId = checkEvent(item, false)
            require(eventId > previous) { "Unordered terminal events" }
            previous = eventId
            val state = item.getString("state")
            if (state == "accepted") {
                require(eventId == active) {
                    "Relay reported an unapproved remote session"
                }
            } else if (active == eventId) {
                active = null
                callbacks.onEnded(eventId, "Relay session $state")
            }
        }
        val after = frame.getString("next_after")
        require(after.isEmpty() || (terminal.length() == 4 && after == previous))
        val current = if (frame.isNull("pending")) null else frame.getJSONObject("pending")
        val now = SystemClock.elapsedRealtime()
        if (current != null) {
            val pendingId = checkEvent(current, true)
            require((0 until terminal.length()).none {
                terminal.getJSONObject(it).getString("request_id") == pendingId
            })
            require(action != pendingId || result != "ok") {
                "Declined invitation is still pending"
            }
            val viewer = current.getString("requester_id")
            val deadline = sent + current.getLong("remaining_ms")
            val old = pending
            pending = if (old == null) Invitation(pendingId, viewer, deadline)
            else {
                require(old.id == pendingId && old.requester == viewer) {
                    "Relay replaced pending invitation"
                }
                old.copy(deadline = minOf(old.deadline, deadline))
            }
            callbacks.onPending(pending?.takeIf { it.deadline > now }?.let {
                PendingRequest(it.id, it.requester, it.deadline)
            })
        } else {
            pending = null
            decline = null
            callbacks.onPending(null)
        }
        cursor = after
        callbacks.onStatus(
            if (completedAction != null && result != "ok") "Relay declined to process decision"
            else if (active != null) "Relay: accepted (Authority/E2E separately required)"
            else "Relay: online (signaling only)"
        )
        action = null
        actionType = null
        phase = Phase.AUTHENTICATED
        nextTick(ws)
    }

    private fun checkEvent(event: JSONObject, isPending: Boolean): String {
        expectFields(event, "request_id", "requester_id", "target_id",
            "state", "remaining_ms")
        val id = event.getString("request_id")
        val requester = event.getString("requester_id")
        val target = event.getString("target_id")
        val state = event.getString("state")
        val time = event.getLong("remaining_ms")
        require(validRequest(id) && validDevice(requester) &&
            validDevice(target) && requester != target && target == localId)
        if (isPending) require(state == "pending" && time in 1..60_000)
        else require(state in TERMINAL && time == 0L)
        return id
    }

    private fun expectFields(frame: JSONObject, vararg names: String) {
        require(frame.length() == names.size && names.all { frame.has(it) }) {
            "Unexpected Relay fields"
        }
    }

    private fun fail(ws: WebSocket, message: String, retryable: Boolean) {
        if (ws !== socket) return
        socket = null
        ws.cancel()
        active?.let { callbacks.onEnded(it, "Relay connection lost") }
        tick?.let { handler.removeCallbacks(it) }
        tick = null
        reset()
        callbacks.onPending(null)
        callbacks.onStatus(message)
        if (retryable && running) {
            val seconds = delaySeconds
            delaySeconds = (delaySeconds * 2).coerceAtMost(30)
            val run = Runnable {
                retry = null
                if (running) connect()
            }
            retry = run
            handler.postDelayed(run, seconds * 1000)
        } else running = false
    }

    private fun reset() {
        phase = Phase.CONNECTING
        seq = 0L
        sent = 0L
        action = null
        actionType = null
        cursor = ""
        pending = null
        decline = null
        accept = null
        end = null
        active = null
    }

    companion object {
        private const val PROTOCOL = "eloneal-consent-v1"
        private val RESULTS = setOf("ok", "unavailable", "busy", "rate_limited", "rejected", "capacity")
        private val TERMINAL = setOf("accepted", "ended", "declined", "cancelled", "expired")
        private fun validDevice(s: String) = s.matches(Regex("[1-9][0-9]{8}"))
        private fun validRequest(s: String) = s.matches(Regex("[0-9a-f]{64}"))
        private fun base64Url(data: ByteArray) =
            Base64.encodeToString(data, Base64.NO_PADDING or Base64.NO_WRAP or Base64.URL_SAFE)
        private fun canonicalBase64(value: String, length: Int): Boolean = try {
            val bytes = Base64.decode(value, Base64.NO_PADDING or Base64.NO_WRAP or Base64.URL_SAFE)
            bytes.size == length && base64Url(bytes) == value
        } catch (_: IllegalArgumentException) {
            false
        }
    }
}
