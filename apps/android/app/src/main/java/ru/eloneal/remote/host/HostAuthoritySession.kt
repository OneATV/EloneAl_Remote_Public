package ru.eloneal.remote.host

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

/**
 * Consent-scoped Authority admission PREPARATION ONLY.
 *
 * A local user gesture authorizes a single, exact incoming invitation to
 * make its one-use Authority Join. No Relay "accepted" decision, E2E media,
 * screen capture, Accessibility gesture or operator input is enabled here.
 *
 * A single worker owns attempts/challenges; main-thread cancellation retires
 * permission immediately, including while a network call is in flight.
 * Best-effort Stop is sent with the bound client mTLS identity afterward.
 */
internal class HostAuthoritySession(context: Context, private val callbacks: Callbacks) {
    interface Callbacks {
        fun onStatus(status: String)
        fun onHostJoined(requestId: String)
        fun onPaired(requestId: String)
        fun onRetired(requestId: String)
    }

    class Request private constructor(
        val origin: String,
        val hostId: String,
        val viewerId: String,
        val requestId: String,
        val expiresAtElapsedMs: Long,
        val trusted: HostDeploymentTrust.Verified,
        val pins: HostAuthorityPeerPins.Pins,
    ) {
        companion object {
            fun checked(
                origin: String,
                hostId: String,
                viewerId: String,
                requestId: String,
                expiresAtElapsedMs: Long,
                trusted: HostDeploymentTrust.Verified,
                pins: HostAuthorityPeerPins.Pins,
            ): Request {
                require(origin == RelaySettings.canonicalOrigin(origin))
                require(hostId.matches(Regex("[1-9][0-9]{8}")) &&
                    viewerId.matches(Regex("[1-9][0-9]{8}")) && viewerId != hostId)
                require(requestId.matches(Regex("[0-9a-f]{64}")))
                require(expiresAtElapsedMs > SystemClock.elapsedRealtime())
                require(trusted.deploymentId.size == 32 &&
                    trusted.deploymentId.any { it.toInt() != 0 })
                require(pins.viewerSha256.size == 32 && pins.hostSha256.size == 32 &&
                    pins.viewerSha256.any { it.toInt() != 0 } &&
                    pins.hostSha256.any { it.toInt() != 0 } &&
                    !pins.viewerSha256.contentEquals(pins.hostSha256))
                // Pin arrays are copied: a mutable UI object must not be able
                // to change the Authority context after local consent.
                return Request(
                    origin, hostId, viewerId, requestId, expiresAtElapsedMs,
                    trusted.copy(
                        deploymentId = trusted.deploymentId.clone(),
                        authorityHttpsRoot = trusted.authorityHttpsRoot.clone(),
                        endpointCa = trusted.endpointCa.clone(),
                    ),
                    HostAuthorityPeerPins.Pins(
                        pins.viewerSha256.clone(), pins.hostSha256.clone(),
                    ),
                )
            }
        }
    }

    private data class Observation(
        val attempt: ByteArray,
        val challenge: ByteArray,
        val challengeDeadline: Long,
        val leaseDeadline: Long?,
    )
    private data class Live(
        val request: Request,
        val context: ByteArray,
        var observation: Observation,
    )

    private val worker: ScheduledExecutorService =
        Executors.newSingleThreadScheduledExecutor()
    private val main = Handler(Looper.getMainLooper())
    private val api = HostAuthorityPeerPins(context.applicationContext)
    @Volatile private var generation = 0L
    @Volatile private var closed = false
    @Volatile private var joinedRequestId: String? = null
    @Volatile private var relayAcceptedId: String? = null
    @Volatile private var pairedRequestId: String? = null
    @Volatile private var pairedUntilElapsedMs = 0L

    fun pairedLive(requestId: String): Boolean =
        !closed && pairedRequestId == requestId &&
            relayAcceptedId == requestId &&
            SystemClock.elapsedRealtime() < pairedUntilElapsedMs

    /** Call only after a successful authenticated Relay 'accepted' ACK. */
    fun markRelayAccepted(requestId: String) {
        require(Looper.myLooper() == Looper.getMainLooper())
        require(joinedRequestId == requestId && !closed) {
            "Authority Host join is not current"
        }
        relayAcceptedId = requestId
        // Pairing may have completed just before the Relay ACK was
        // dispatched to MainActivity. Never lose that one-time transition.
        if (pairedRequestId == requestId &&
            SystemClock.elapsedRealtime() < pairedUntilElapsedMs) {
            callbacks.onPaired(requestId)
        }
    }

    // Access to live is confined to the single Authority worker.
    private var live: Live? = null

    /** Must be called from a fresh, explicit Android-local button press. */
    fun approveAndPrepare(input: Request) {
        require(Looper.myLooper() == Looper.getMainLooper())
        check(!closed) { "Authority preparation is closed" }
        val ticket = ++generation
        joinedRequestId = null
        relayAcceptedId = null
        pairedRequestId = null
        pairedUntilElapsedMs = 0L
        callbacks.onStatus("Authority: preparing this request...")
        worker.execute {
            stopActive()
            if (ticket != generation || closed) return@execute
            try {
                require(SystemClock.elapsedRealtime() < input.expiresAtElapsedMs) {
                    "Incoming invitation expired before local Join"
                }
                val context = buildContext(input)
                val command = command(context, 1, null)
                val sent = SystemClock.elapsedRealtime()
                require(sent < input.expiresAtElapsedMs) {
                    "Incoming invitation expired before Authority Join"
                }
                val response = api.sessionCommand(input.hostId, input.trusted, command)
                val observation = parse(response, command, sent, null)
                live = Live(input, context, observation)
                if (ticket != generation || closed) {
                    stopActive()
                    return@execute
                }
                joinedRequestId = input.requestId
                main.post {
                    if (!closed && generation == ticket && joinedRequestId == input.requestId) {
                        callbacks.onHostJoined(input.requestId)
                    }
                }
                report(ticket, observation)
                scheduleRenew(ticket)
            } catch (e: Exception) {
                stopActive()
                report(ticket, "Authority denied preparation: " +
                    (e.message ?: "authorization unavailable"))
            }
        }
    }

    /** Local withdrawal is immediate. Network Stop is best-effort afterward. */
    fun retire() {
        require(Looper.myLooper() == Looper.getMainLooper())
        ++generation
        val old = joinedRequestId
        joinedRequestId = null
        relayAcceptedId = null
        pairedRequestId = null
        pairedUntilElapsedMs = 0L
        if (old != null) callbacks.onRetired(old)
        callbacks.onStatus("Authority: stopped")
        if (!closed) worker.execute { stopActive() }
    }

    fun close() {
        require(Looper.myLooper() == Looper.getMainLooper())
        if (closed) return
        ++generation
        val old = joinedRequestId
        joinedRequestId = null
        relayAcceptedId = null
        pairedRequestId = null
        pairedUntilElapsedMs = 0L
        if (old != null) callbacks.onRetired(old)
        closed = true
        // Draining Stop is preferred to shutdownNow(), which can strand a
        // just-joined attempt at Authority without cleanup.
        worker.execute { stopActive() }
        worker.shutdown()
    }

    private fun buildContext(input: Request): ByteArray {
        val ctx = ByteArray(147)
        input.trusted.deploymentId.copyInto(ctx, 1)
        val requestBytes = ByteArray(32) {
            input.requestId.substring(it * 2, it * 2 + 2).toInt(16).toByte()
        }
        require(requestBytes.any { it.toInt() != 0 })
        requestBytes.copyInto(ctx, 33)
        input.viewerId.toByteArray(Charsets.US_ASCII).copyInto(ctx, 65)
        input.hostId.toByteArray(Charsets.US_ASCII).copyInto(ctx, 74)
        input.pins.viewerSha256.copyInto(ctx, 83)
        input.pins.hostSha256.copyInto(ctx, 115)
        return ctx
    }

    private fun command(context: ByteArray, operation: Int, prior: Observation?): ByteArray {
        require(context.size == 147 && operation in 1..3)
        require((operation == 1) == (prior == null))
        val request = ByteArray(211)
        context.copyInto(request, 0)
        request[0] = operation.toByte()
        if (prior != null) {
            prior.attempt.copyInto(request, 147)
            if (operation == 2) prior.challenge.copyInto(request, 179)
        }
        return request
    }

    private fun parse(
        response: ByteArray,
        command: ByteArray,
        sent: Long,
        prior: Observation?,
    ): Observation {
        val now = SystemClock.elapsedRealtime()
        require(response.size == 278 && response.copyOfRange(0, 211).contentEquals(command) &&
            now >= sent && now - sent < FRESHNESS_MS) {
            "Invalid or stale Authority response"
        }
        val attempt = response.copyOfRange(211, 243)
        val challenge = response.copyOfRange(243, 275)
        require(attempt.any { it.toInt() != 0 } &&
            challenge.any { it.toInt() != 0 }) { "Invalid Authority nonce" }
        if (prior != null) {
            require(attempt.contentEquals(prior.attempt) &&
                !challenge.contentEquals(prior.challenge)) { "Authority challenge mismatch" }
        }
        val ready = response[275].toInt() and 0xff
        val milliseconds = ((response[276].toInt() and 0xff) shl 8) or
            (response[277].toInt() and 0xff)
        val lease = when {
            ready == 0 && milliseconds == 0 -> null
            ready == 1 && milliseconds in 1..10000 -> sent + milliseconds
            else -> error("Invalid Authority lease")
        }
        require(lease == null || now < lease) { "Authority lease expired in transit" }
        if (prior?.leaseDeadline != null) {
            require(lease != null && now < prior.leaseDeadline) {
                "Authority paired lease lost during renewal"
            }
        }
        return Observation(attempt, challenge, sent + FRESHNESS_MS, lease)
    }

    private fun scheduleRenew(ticket: Long) {
        val current = live ?: return
        if (ticket != generation || closed) return
        val observation = current.observation
        val now = SystemClock.elapsedRealtime()
        val deadline = observation.leaseDeadline ?: observation.challengeDeadline
        // Before Relay acceptance the invitation may expire. After the
        // authenticated accepted ACK, the request becomes rolling/liveness
        // based at Relay and must NOT be tied to the old pending TTL.
        val accepted = relayAcceptedId == current.request.requestId
        val remaining = minOf(
            deadline,
            if (accepted) Long.MAX_VALUE else current.request.expiresAtElapsedMs,
        ) - now
        if (remaining <= MIN_RENEW_WINDOW_MS) {
            report(ticket, "Authority: request or authorization expired")
            stopActive()
            return
        }
        // One renewal approximately every four seconds, only while this
        // exact local approval and invitation remain valid. No fast polls.
        worker.schedule(Runnable { renew(ticket) },
            minOf(4_000L, remaining / 2), TimeUnit.MILLISECONDS)
    }

    private fun renew(ticket: Long) {
        if (ticket != generation || closed) return
        val current = live ?: return
        val prior = current.observation
        val now = SystemClock.elapsedRealtime()
        val deadline = prior.leaseDeadline ?: prior.challengeDeadline
        if (now >= deadline ||
            (relayAcceptedId != current.request.requestId &&
                now >= current.request.expiresAtElapsedMs)) {
            report(ticket, "Authority: authorization or invitation expired")
            stopActive()
            return
        }
        try {
            val command = command(current.context, 2, prior)
            val sent = SystemClock.elapsedRealtime()
            val response = api.sessionCommand(current.request.hostId, current.request.trusted, command)
            val updated = parse(response, command, sent, prior)
            if (ticket != generation || closed ||
                SystemClock.elapsedRealtime() >= deadline) {
                stopActive()
                return
            }
            current.observation = updated
            report(ticket, updated)
            scheduleRenew(ticket)
        } catch (e: Exception) {
            stopActive()
            report(ticket, "Authority: preparation retired (" +
                (e.message ?: "renewal rejected") + ")")
        }
    }

    private fun stopActive() {
        val item = live ?: return
        live = null // locally revoke before doing any blocking I/O
        if (joinedRequestId == item.request.requestId) {
            joinedRequestId = null
            relayAcceptedId = null
            pairedRequestId = null
            pairedUntilElapsedMs = 0L
            val retired = item.request.requestId
            main.post { callbacks.onRetired(retired) }
        }
        try {
            api.sessionCommand(item.request.hostId, item.request.trusted,
                command(item.context, 3, item.observation))
        } catch (_: Exception) {
            // Local permission is always withdrawn; Authority will expire
            // an unknown remote attempt even when Stop cannot reach it.
        }
    }

    private fun report(ticket: Long, observation: Observation) {
        val requestId = live?.request?.requestId ?: return
        val newUntil = observation.leaseDeadline ?: 0L
        val wasPaired = pairedRequestId == requestId &&
            SystemClock.elapsedRealtime() < pairedUntilElapsedMs
        if (newUntil > SystemClock.elapsedRealtime()) {
            pairedRequestId = requestId
            pairedUntilElapsedMs = newUntil
            if (!wasPaired) {
                main.post {
                    if (!closed && ticket == generation && pairedLive(requestId)) {
                        callbacks.onPaired(requestId)
                    }
                }
            }
        } else {
            pairedUntilElapsedMs = 0L
            pairedRequestId = null
        }
        val message = if (newUntil > SystemClock.elapsedRealtime())
            "Authority: paired lease active"
        else "Authority: Host joined; waiting for Operator Authority join"
        report(ticket, message)
    }

    private fun report(ticket: Long, message: String) {
        main.post {
            if (!closed && ticket == generation) callbacks.onStatus(message)
        }
    }

    companion object {
        private const val FRESHNESS_MS = 10_000L
        private const val MIN_RENEW_WINDOW_MS = 1_500L
    }
}
