package ru.eloneal.remote.host

import android.content.Context
import android.os.Handler
import android.os.Looper
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * One attended product Host session, with view-only default and an
 * optional separately-approved Android Accessibility control capability.
 *
 * The caller must receive a successful Relay accepted ACK and a
 * currently paired, independently authenticated Authority lease BEFORE
 * creating this owner. An active Android MediaProjection is mandatory.
 *
 * All E2E TLS 1.3 channels bind the exact current request ID, deployment,
 * endpoints and verified leaf pins. Raw ImageReader frames remain in-process;
 * JPEG tiles can leave only over the inner E2E TLS media stream.
 *
 * The input channel always advertises monitor geometry/empty clipboard.
 * If and ONLY if the user separately enabled control for this exact
 * request, its pointer gestures may go to Android Accessibility.
 * Arbitrary typing and clipboard mutation remain disabled.
 */
internal class HostRemoteSession(
    private val context: Context,
    private val request: HostAuthoritySession.Request,
    private val authorizationLive: () -> Boolean,
    private val controlAllowed: Boolean,
    private val filesAllowed: Boolean,
    private val callback: Callback,
) {
    interface Callback {
        fun onStatus(requestId: String, status: String)
        fun onFailure(requestId: String, reason: String)
    }

    private val retired = AtomicBoolean(false)
    private val worker = Executors.newFixedThreadPool(3)
    private val main = Handler(Looper.getMainLooper())
    private val ended = CountDownLatch(1)
    private val channelLock = Any()
    private var mediaPhase = "not started"
    private var inputPhase = "not started"
    private var filePhase = "not started"
    private var sentTiles = 0L
    @Volatile private var media: HostE2eServer? = null
    @Volatile private var input: HostE2eServer? = null
    @Volatile private var files: HostE2eServer? = null

    private fun live(): Boolean =
        !retired.get() &&
            ProjectionService.isCapturing &&
            HostSessionGate.permits(request.requestId) &&
            authorizationLive()

    fun start() {
        require(Looper.myLooper() == Looper.getMainLooper())
        require(!retired.get() && ProjectionService.isCapturing &&
            authorizationLive()) { "Android E2E session authorization is not live" }

        // Local media capability is opened only after *both* the explicit
        // Android consent and the Authority paired lease already exist.
        HostSessionGate.authorize(request.requestId)
        HostInputGrant.revoke()
        if (controlAllowed && HostAccessibilityService.isEnabled()) {
            HostInputGrant.authorize(request.requestId)
        }
        update(
            if (HostInputGrant.permits(request.requestId))
                "E2E: starting encrypted screen + attended control"
            else "E2E: starting encrypted view-only session"
        )
        worker.execute { runMedia() }
        worker.execute { runInput() }
        worker.execute { runFiles() }
    }

    private fun runFiles() {
        var channel: HostE2eServer? = null
        try {
            if (!live()) return
            val connected = HostE2eServer.connect(
                context.applicationContext,
                request.origin,
                request.requestId,
                request.viewerId,
                request.hostId,
                request.trusted,
                request.pins,
                HostProductDataTransport.Kind.FILES,
                onPhase = { updateChannel("files", it) },
            )
            channel = connected
            files = connected
            if (!live()) return
            // The local Android all-files grant and this exact session's
            // user approval are BOTH required; viewing alone grants nothing.
            val manager = if (filesAllowed && HostAndroidFiles.isAvailable()) {
                HostAndroidFiles(context.applicationContext)
            } else null
            updateChannel("files",
                if (manager != null) "E2E ready; Android shared storage enabled"
                else "E2E ready; Android files not shared for this session",
            )
            HostFileProtocol(
                context.applicationContext, connected, request.requestId,
                ::live, manager,
            ).run()
        } catch (e: Exception) {
            // Files are optional: do not end working video/control simply
            // because the OS document provider or file channel failed.
            updateChannel("files", "Unavailable: " + describeFailure(e))
        } finally {
            channel?.close()
            files = null
        }
    }

    private fun runMedia() {
        var channel: HostE2eServer? = null
        try {
            if (!live()) return
            val connected = HostE2eServer.connect(
                context.applicationContext,
                request.origin,
                request.requestId,
                request.viewerId,
                request.hostId,
                request.trusted,
                request.pins,
                HostProductDataTransport.Kind.MEDIA,
                onPhase = { updateChannel("media", it) },
            )
            channel = connected
            media = connected
            if (!live()) return

            HostCaptureBridge.attach(
                request.requestId,
                isAuthorizedNow = { live() },
                outboundBufferedBytes = { connected.outboundBufferedBytes() },
                onEncryptedTile = { tile ->
                    if (!live()) throw IOException("Android E2E media permission withdrawn")
                    connected.sendProtected(tile)
                    val count = synchronized(channelLock) { ++sentTiles }
                    if (count == 1L || count == 16L) {
                        updateChannel("media", "Encrypted JPEG tiles submitted: $count")
                    }
                },
                onFailure = { message ->
                    failed("E2E capture: $message")
                },
            )
            updateChannel("media", "E2E ready; awaiting Android capture updates")
            // No fast polling or artificial frame rate. The ImageReader
            // callback drives tiles; consent revocation wakes this latch.
            ended.await()
        } catch (e: Exception) {
            failed("E2E media: " + describeFailure(e))
        } finally {
            HostCaptureBridge.revoke(request.requestId)
            channel?.close()
            media = null
        }
    }

    private fun runInput() {
        var channel: HostE2eServer? = null
        try {
            if (!live()) return
            val connected = HostE2eServer.connect(
                context.applicationContext,
                request.origin,
                request.requestId,
                request.viewerId,
                request.hostId,
                request.trusted,
                request.pins,
                HostProductDataTransport.Kind.INPUT,
                onPhase = { updateChannel("input", it) },
            )
            channel = connected
            input = connected
            if (!live()) return
            updateChannel("input",
                if (HostInputGrant.permits(request.requestId))
                    "E2E ready; Android gestures enabled by local consent"
                else "E2E ready; view-only monitor protocol"
            )
            HostInputProtocol(connected, ::live, request.requestId).run()
        } catch (e: Exception) {
            failed("E2E input: " + describeFailure(e))
        } finally {
            channel?.close()
            input = null
        }
    }

    private fun describeFailure(error: Exception): String {
        // Preserve the actual nested TLS/transport cause for Android UI.
        // Never print private key material, certificate DER, challenges or
        // request IDs; only bounded exception messages are displayed.
        val chain = ArrayList<String>(3)
        var current: Throwable? = error
        while (current != null && chain.size < 3) {
            val name = current.javaClass.simpleName.ifEmpty { "Error" }
            val description = current.message?.replace(Regex("[\\r\\n]+"), " ")
                ?.take(160)?.takeIf { it.isNotBlank() }
            chain.add(if (description == null) name else "$name: $description")
            current = current.cause
        }
        return chain.joinToString(" / ").take(370)
    }

    private fun updateChannel(kind: String, phase: String) {
        val full = synchronized(channelLock) {
            when (kind) {
                "media" -> mediaPhase = phase
                "input" -> inputPhase = phase
                "files" -> filePhase = phase
            }
            "Media: $mediaPhase | Input: $inputPhase | Files: $filePhase"
        }
        update(full)
    }

    private fun failed(message: String) {
        if (retired.get()) return
        main.post {
            if (!retired.get()) {
                // A failed required channel invalidates the entire consent
                // session; MainActivity stops Authority and ends Relay.
                callback.onFailure(request.requestId, message)
            }
        }
    }

    private fun update(message: String) {
        if (retired.get()) return
        main.post {
            if (!retired.get()) callback.onStatus(request.requestId, message)
        }
    }

    /** Synchronously revoke local capability; network teardown is async. */
    fun stop() {
        require(Looper.myLooper() == Looper.getMainLooper())
        if (!retired.compareAndSet(false, true)) return
        HostInputGrant.revoke()
        HostSessionGate.revoke()
        HostCaptureBridge.revoke(request.requestId)
        ended.countDown()
        media?.abort()
        input?.abort()
        files?.abort()
        worker.shutdownNow()
    }
}
