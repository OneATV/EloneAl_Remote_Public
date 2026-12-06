package ru.eloneal.remote.host

import android.graphics.PixelFormat
import android.media.Image
import android.os.SystemClock
import java.io.IOException
import java.util.concurrent.ArrayBlockingQueue

/**
 * MediaProjection -> gated ERS4/JPEG encoder.
 *
 * The ImageReader callback MUST remain responsive. It copies at most one
 * waiting RGBA snapshot and closes the Android Image immediately; a
 * dedicated per-session worker does expensive tile diffs, JPEG encoding
 * and encrypted WebSocket I/O. If the network is slower than the screen,
 * incoming frames are dropped instead of storing an unbounded queue of
 * obsolete screenshots.
 *
 * Every outgoing tile is checked for current user consent, the exact
 * paired Authority lease and the same session owner. This bridge never
 * opens a connection or forwards raw RGBA to Relay.
 */
internal object HostCaptureBridge {
    private class Consumer(
        val requestId: String,
        val isAuthorizedNow: () -> Boolean,
        val outboundBufferedBytes: () -> Long,
        val onEncryptedTile: (ByteArray) -> Unit,
        val onFailure: (String) -> Unit,
    ) {
        // Used only by the MediaProjection capture callback thread.
        var lastEnqueuedAtMs: Long = 0L
        @Volatile var lastRemoteInputAtMs: Long = 0L
        // Only one pending frame, in addition to the one being encoded.
        val pending = ArrayBlockingQueue<HostTileEncoder.RgbaFrame>(1)
        val encoder = HostTileEncoder()
        lateinit var worker: Thread
    }

    private val lock = Any()
    @Volatile private var consumer: Consumer? = null

    /** Called ONLY by the live, attended HostRemoteSession owner. */
    fun attach(
        requestId: String,
        isAuthorizedNow: () -> Boolean,
        outboundBufferedBytes: () -> Long,
        onEncryptedTile: (ByteArray) -> Unit,
        onFailure: (String) -> Unit,
    ) {
        require(requestId.matches(Regex("[0-9a-f]{64}")) && requestId.any { it != '0' })
        require(HostSessionGate.permits(requestId)) {
            "Host capture cannot bind without local grant and active projection"
        }
        synchronized(lock) {
            check(consumer == null) { "Android E2E capture already has an owner" }
            val c = Consumer(requestId, isAuthorizedNow, outboundBufferedBytes,
                onEncryptedTile, onFailure)
            val thread = Thread({ encodeLoop(c) }, "EloneAl-JPEG-E2E").apply {
                isDaemon = true
            }
            c.worker = thread
            consumer = c
            thread.start()
        }
    }

    /**
     * Interactive feedback should not wait behind stale screenshots.
     * This marker contains no remote text or pixel data.
     */
    fun noteControlActivity(requestId: String) {
        val current = consumer ?: return
        if (current.requestId == requestId && HostInputGrant.permits(requestId)) {
            current.lastRemoteInputAtMs = SystemClock.elapsedRealtime()
        }
    }

    /**
     * Withdraw local capability FIRST, then interrupt the JPEG worker.
     * The session owner separately aborts both encrypted transports.
     */
    fun revoke(requestId: String? = null) {
        val old = synchronized(lock) {
            val active = consumer
            if (requestId == null || active?.requestId == requestId) {
                consumer = null
                active
            } else null
        }
        if (old != null) {
            while (true) {
                val discarded = old.pending.poll() ?: break
                discarded.erase()
            }
            old.worker.interrupt()
        }
    }

    /**
     * Runs on MediaProjection's ImageReader thread. This callback NEVER
     * performs JPEG compression, sends a network frame or waits for TLS.
     * Image ownership stays with ProjectionService and it always closes it.
     */
    fun consume(image: Image) {
        val current = consumer ?: return
        if (!eligible(current)) {
            revoke(current.requestId)
            return
        }
        // At most one waiting RGBA image. Replace a stale waiting
        // snapshot with a newer one; never interrupt the frame currently
        // being encoded or a TLS record already in flight.
        try {
            // Under moving video every tile changes. If the asynchronous
            // ciphertext queue has grown, skip capturing this frame rather
            // than compressing another 20+ JPEG tiles and disconnecting.
            // Never drop or reuse an individual TLS record.
            val backlog = current.outboundBufferedBytes()
            if (backlog >= MAX_OUTBOUND_BACKLOG) return
            val now = SystemClock.elapsedRealtime()
            val interactive = now - current.lastRemoteInputAtMs in 0L..1200L
            val minimumInterval = when {
                backlog >= ELEVATED_BACKLOG -> if (interactive) 140L else 240L
                interactive -> 70L
                else -> 100L
            }
            if (now - current.lastEnqueuedAtMs < minimumInterval) return
            // Take the new snapshot before dropping the older one, so
            // failures leave the existing pending frame usable.
            val snapshot = copyFrame(image)
            if (!eligible(current)) {
                snapshot.erase()
                return
            }
            if (!current.pending.offer(snapshot)) {
                current.pending.poll()?.erase()
                if (!current.pending.offer(snapshot)) snapshot.erase()
            }
            current.lastEnqueuedAtMs = now
        } catch (e: Exception) {
            revoke(current.requestId)
            try {
                current.onFailure(e.message ?: "Android capture snapshot failed")
            } catch (_: Exception) {
                // Capture and E2E transport remain revoked even if the
                // session UI has already been destroyed.
            }
        }
    }

    private fun copyFrame(image: Image): HostTileEncoder.RgbaFrame {
        require(image.format == PixelFormat.RGBA_8888) {
            "Android projection did not supply RGBA_8888"
        }
        val sw = image.width
        val sh = image.height
        require(sw in 2..3840 && sh in 2..2160 &&
            sw % 2 == 0 && sh % 2 == 0) {
            "Unsupported Android projection dimensions"
        }
        val plane = image.planes.singleOrNull()
            ?: error("Android projection does not have one pixel plane")
        require(plane.pixelStride == 4 && plane.rowStride >= sw * 4) {
            "Unexpected Android RGBA plane alignment"
        }
        val highestByte = (sh - 1).toLong() * plane.rowStride +
            (sw - 1).toLong() * 4L + 3L
        require(highestByte < plane.buffer.limit()) {
            "Truncated Android RGBA projection buffer"
        }

        val rowBytes = sw * 4
        val copied = ByteArray(rowBytes * sh)
        val src = plane.buffer.duplicate()
        try {
            for (row in 0 until sh) {
                src.position(row * plane.rowStride)
                src.get(copied, row * rowBytes, rowBytes)
            }
            return HostTileEncoder.RgbaFrame(sw, sh, copied)
        } catch (e: Exception) {
            copied.fill(0)
            throw e
        }
    }

    private fun encodeLoop(c: Consumer) {
        try {
            while (consumer === c && !Thread.currentThread().isInterrupted) {
                val frame = c.pending.take()
                try {
                    if (!eligible(c)) break
                    // A pending snapshot is allowed to become obsolete if
                    // video has already filled the output queue. Its JPEG
                    // hashes have not changed, so the next accepted frame
                    // will bring the viewer up to date correctly.
                    if (c.outboundBufferedBytes() >= MAX_OUTBOUND_BACKLOG) continue
                    val interactive =
                        SystemClock.elapsedRealtime() - c.lastRemoteInputAtMs in 0L..1200L
                    val startedAtMs = SystemClock.elapsedRealtime()
                    c.encoder.encode(frame,
                        quality = if (interactive) 50 else 60,
                        shouldYield = { sentTiles ->
                            // Only abandon a partially encoded snapshot when
                            // a NEWER snapshot is already queued. Otherwise a
                            // perfectly static screen could remain incomplete
                            // forever after a mid-frame yield.
                            sentTiles >= MIN_TILES_BEFORE_YIELD &&
                                c.pending.isNotEmpty() &&
                                (c.outboundBufferedBytes() >= ELEVATED_BACKLOG ||
                                    SystemClock.elapsedRealtime() -
                                        startedAtMs >= MAX_ENCODING_BURST_MS)
                        },
                    ) { tile ->
                        // A session could be revoked while JPEG compresses
                        // a tile; never send it unless authorization is still
                        // current at the precise delivery boundary.
                        if (!eligible(c)) throw IOException("Android E2E permission withdrawn")
                        c.onEncryptedTile(tile)
                    }
                } finally {
                    frame.erase()
                }
            }
        } catch (_: InterruptedException) {
            // Expected on local consent revocation or session end.
        } catch (e: Exception) {
            if (consumer === c) {
                revoke(c.requestId)
                try {
                    c.onFailure(e.message ?: "Android JPEG E2E worker failed")
                } catch (_: Exception) {
                    // Local permissions remain revoked.
                }
            }
        } finally {
            while (true) {
                val discarded = c.pending.poll() ?: break
                discarded.erase()
            }
            c.encoder.close()
        }
    }

    private const val ELEVATED_BACKLOG = 64L * 1024L
    private const val MAX_OUTBOUND_BACKLOG = 192L * 1024L
    // Avoid serializing a whole high-motion screen before handling a
    // newer frame. First send a few tiles to keep progress reliable.
    private const val MIN_TILES_BEFORE_YIELD = 4
    private const val MAX_ENCODING_BURST_MS = 90L

    private fun eligible(c: Consumer): Boolean =
        consumer === c &&
            HostSessionGate.permits(c.requestId) &&
            c.isAuthorizedNow()
}
