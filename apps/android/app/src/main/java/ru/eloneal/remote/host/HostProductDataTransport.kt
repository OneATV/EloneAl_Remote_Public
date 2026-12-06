package ru.eloneal.remote.host

import android.content.Context
import android.os.Looper
import android.util.Base64
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.TlsVersion
import okio.ByteString
import okio.ByteString.Companion.toByteString
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.json.JSONObject
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Proxy
import java.net.URI
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Authenticated OUTER Relay transport for one accepted product request.
 *
 * The Relay sees the request ID, the registration public key and opaque TLS
 * records only. It MUST NOT carry raw media, input or credentials. The caller
 * must establish separate inner mutual TLS with Authority-pinned peer certs.
 *
 * This class never opens a connection on its own. Only HostRemoteSession
 * may use it after user approval, Relay acceptance and paired Authority.
 */
internal class HostProductDataTransport private constructor(
    private val requestId: String,
    private val protocol: String,
) : AutoCloseable {
    enum class Kind(val path: String, val subprotocol: String, val proofDomain: String) {
        MEDIA("/v1/session/data", "eloneal-data-v1", "EloneAl-Remote/product-data/v1"),
        INPUT("/v1/session/input", "eloneal-input-v1", "EloneAl-Remote/product-input/v1"),
        FILES("/v1/session/files", "eloneal-files-v1", "EloneAl-Remote/product-files/v1"),
    }

    private val closed = AtomicBoolean(false)
    private val started = CountDownLatch(1)
    // Windows sends up to 1 MiB of file DATA before waiting for a
    // checkpoint ACK. That is at least 64 encrypted WebSocket frames,
    // sometimes more due to TLS and packet headers. The ordinary 32-frame
    // media/input queue would overflow and abort large file uploads.
    // Allocate extra bounded buffering ONLY for the independent FILES stream.
    private val fileChannel = protocol == Kind.FILES.subprotocol
    private val inbound = ArrayBlockingQueue<ByteArray>(if (fileChannel) 128 else 32)
    private val writeLock = Any()
    @Volatile private var socket: WebSocket? = null
    @Volatile private var authenticated = false
    @Volatile private var failure: IOException? = null
    private var pendingBytes = ByteArray(0)
    private var position = 0
    @Volatile private var receiveTimeoutMillis = 8_000L

    val input: InputStream = object : InputStream() {
        override fun read(): Int {
            val item = ByteArray(1)
            return if (read(item, 0, 1) < 0) -1 else item[0].toInt() and 0xff
        }

        override fun read(dst: ByteArray, offset: Int, length: Int): Int {
            require(offset >= 0 && length >= 0 && offset <= dst.size - length)
            if (length == 0) return 0
            synchronized(this@HostProductDataTransport) {
                while (position == pendingBytes.size) {
                    if (closed.get() && inbound.isEmpty()) {
                        throw failure ?: IOException("Relay product data connection closed")
                    }
                    val item = if (receiveTimeoutMillis == 0L) inbound.take()
                        else inbound.poll(receiveTimeoutMillis, TimeUnit.MILLISECONDS)
                    if (item == null) throw IOException("Timed out receiving E2E transport")
                    if (item.isEmpty()) {
                        throw failure ?: IOException("Relay product data connection closed")
                    }
                    pendingBytes = item
                    position = 0
                }
                val count = minOf(length, pendingBytes.size - position)
                System.arraycopy(pendingBytes, position, dst, offset, count)
                position += count
                if (position == pendingBytes.size) {
                    pendingBytes.fill(0)
                    pendingBytes = ByteArray(0)
                    position = 0
                }
                return count
            }
        }
    }

    val output: OutputStream = object : OutputStream() {
        override fun write(value: Int) = write(byteArrayOf(value.toByte()), 0, 1)

        override fun write(src: ByteArray, offset: Int, length: Int) {
            require(offset >= 0 && length >= 0 && offset <= src.size - length)
            if (length == 0) return
            synchronized(writeLock) {
                val ws = socket ?: throw IOException("Relay product connection not open")
                if (!authenticated || closed.get()) {
                    throw failure ?: IOException("Relay product connection not authenticated")
                }
                var pos = offset
                val end = offset + length
                while (pos < end) {
                    // Rust's product_data::ProductDataStream also writes at
                    // most 16 KiB TLS-record chunks to the opaque WS channel.
                    val count = minOf(16 * 1024, end - pos)
                    // The WebSocket's queue is asynchronous. Let it drain
                    // briefly instead of terminating a valid session during
                    // rapid screen scrolls. The capture bridge already
                    // coalesces frames to at most one waiting RGBA snapshot.
                    // A burst of high-motion content can temporarily fill
                    // OkHttp's asynchronous ciphertext queue. The capture
                    // producer now throttles itself using queueSize(), so
                    // allow this in-flight TLS record to finish before
                    // declaring the actual transport stalled. This is still
                    // a bounded wait: a permanently stuck peer fails closed.
                    val deadline = android.os.SystemClock.elapsedRealtime() + 12_000L
                    while (ws.queueSize() > 384L * 1024 && !closed.get()) {
                        if (android.os.SystemClock.elapsedRealtime() >= deadline) {
                            throw IOException("Relay media queue remained full for 12 seconds")
                        }
                        Thread.sleep(20L)
                    }
                    if (closed.get()) throw IOException("E2E transport was revoked")
                    if (!ws.send(src.copyOfRange(pos, pos + count).toByteString())) {
                        throw IOException("Relay rejected encrypted product bytes")
                    }
                    pos += count
                }
            }
        }
    }

    /**
     * WebSocket queue only (ciphertext), safe to read from the capture
     * thread. No access to plaintext, credentials or TLS record content.
     * Returning a saturated value when closed fails screen capture closed.
     */
    fun outboundBufferedBytes(): Long {
        if (closed.get() || !authenticated) return Long.MAX_VALUE
        return socket?.queueSize() ?: Long.MAX_VALUE
    }

    fun setLongLived() {
        // Only a completed mutual E2E TLS handshake may remove the
        // initial bounded read deadline. Closing still unblocks reads.
        receiveTimeoutMillis = 0L
    }

    private fun open(
        context: Context,
        origin: String,
        kind: Kind,
        client: OkHttpClient,
        onPhase: (String) -> Unit,
    ) {
        require(Looper.myLooper() != Looper.getMainLooper()) {
            "Product data transport cannot be opened on the Android UI thread"
        }
        val url = URI(origin)
        val address = "wss://" + url.host +
            if (url.port < 0) kind.path else ":" + url.port + kind.path
        val request = Request.Builder().url(address)
            .header("Sec-WebSocket-Protocol", kind.subprotocol)
            .build()

        val identity = HostIdentity(context.applicationContext)
        socket = client.newWebSocket(request, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                if (response.header("Sec-WebSocket-Protocol") != protocol ||
                    response.handshake?.tlsVersion != TlsVersion.TLS_1_3) {
                    terminate(IOException("Unexpected TLS version or Relay product subprotocol"))
                    return
                }
                onPhase("Relay WebSocket upgraded with TLS 1.3; awaiting challenge")
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                try {
                    require(!authenticated && !closed.get()) { "Unexpected plaintext data frame" }
                    require(text.toByteArray(Charsets.UTF_8).size <= 1024) {
                        "Oversized product challenge"
                    }
                    val hello = JSONObject(text)
                    require(hello.length() == 3 && hello.has("type") &&
                        hello.has("server_identity") && hello.has("nonce") &&
                        hello.getString("type") == "challenge"
                    ) { "Invalid product challenge fields" }
                    val server = URI(origin).host
                    require(hello.getString("server_identity") == server) {
                        "Relay product identity mismatch"
                    }
                    val nonce = hello.getString("nonce")
                    val rawNonce = Base64.decode(
                        nonce, Base64.NO_PADDING or Base64.NO_WRAP or Base64.URL_SAFE,
                    )
                    require(rawNonce.size == 32 && base64Url(rawNonce) == nonce) {
                        "Invalid product challenge nonce"
                    }
                    val proof = identity.withRegistrationKey { key ->
                        val publicKey = base64Url(key.generatePublicKey().encoded)
                        val transcript = listOf(
                            kind.proofDomain, server, nonce, requestId, publicKey,
                        ).joinToString("\n").toByteArray(Charsets.UTF_8)
                        val signer = Ed25519Signer()
                        signer.init(true, key)
                        signer.update(transcript, 0, transcript.size)
                        JSONObject().put("type", "proof")
                            .put("request_id", requestId)
                            .put("public_key", publicKey)
                            .put("signature", base64Url(signer.generateSignature()))
                    }
                    check(webSocket.send(proof.toString())) {
                        "Could not send product data proof"
                    }
                    authenticated = true
                    onPhase("Signed Ed25519 proof sent to Relay; awaiting E2E TLS")
                    started.countDown()
                } catch (e: Exception) {
                    terminate(IOException("Product data authentication rejected", e))
                }
            }

            override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                if (!authenticated || closed.get() || bytes.size == 0 || bytes.size > 32768) {
                    terminate(IOException("Invalid opaque E2E transport frame"))
                    return
                }
                // Only the file channel uses bounded backpressure. When the
                // receiver is writing a large file to flash storage, let its
                // worker drain the buffer. Do not silently drop TLS records:
                // that corrupts the E2E stream. An actual stalled receiver
                // still fails closed after a bounded wait.
                val buffered = try {
                    if (fileChannel) {
                        inbound.offer(bytes.toByteArray(), 4L, TimeUnit.SECONDS)
                    } else {
                        inbound.offer(bytes.toByteArray())
                    }
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    false
                }
                if (!buffered) {
                    terminate(IOException(
                        if (fileChannel) "E2E file receiver stalled for 4 seconds"
                        else "Saturated opaque E2E transport",
                    ))
                }
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                terminate(IOException("Product Relay connection failed", t))
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                terminate(IOException("Product Relay connection closed"))
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                terminate(IOException("Product Relay connection closed"))
            }
        })
        if (!started.await(10, TimeUnit.SECONDS) || !authenticated || closed.get()) {
            terminate(IOException("Product Relay challenge/proof not completed"))
            throw failure ?: IOException("Product Relay unavailable")
        }
    }

    private fun terminate(error: IOException) {
        if (closed.compareAndSet(false, true)) {
            failure = error
            started.countDown()
            inbound.clear()
            inbound.offer(ByteArray(0))
            socket?.cancel()
        }
    }

    override fun close() {
        terminate(IOException("Product E2E transport stopped"))
    }

    companion object {
        private fun base64Url(bytes: ByteArray): String =
            Base64.encodeToString(
                bytes, Base64.NO_PADDING or Base64.NO_WRAP or Base64.URL_SAFE,
            )

        fun connect(
            context: Context,
            origin: String,
            requestId: String,
            kind: Kind,
            onPhase: (String) -> Unit = {},
        ): HostProductDataTransport {
            require(RelaySettings.canonicalOrigin(origin) == origin)
            require(requestId.matches(Regex("[0-9a-f]{64}")) &&
                requestId.any { it != '0' }) { "Invalid E2E request ID" }
            val client = OkHttpClient.Builder()
                .proxy(Proxy.NO_PROXY)
                .connectTimeout(5, TimeUnit.SECONDS)
                .readTimeout(0, TimeUnit.SECONDS)
                .build()
            return HostProductDataTransport(requestId, kind.subprotocol).also {
                try {
                    it.open(context, origin, kind, client, onPhase)
                } catch (e: Exception) {
                    it.close()
                    throw e
                }
            }
        }
    }
}
