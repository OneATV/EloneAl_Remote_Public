package ru.eloneal.remote.host

import android.content.Context
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.jsse.BCX509ExtendedKeyManager
import org.bouncycastle.jsse.BCX509Key
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider
import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.Socket
import java.nio.ByteBuffer
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Principal
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

/**
 * Host half of the EXACT existing product E2E TLS 1.3 protocol.
 *
 * The outer WebSocket is an opaque byte-stream adapter. BCJSSE runs in
 * SERVER mode (Windows Viewer is the client), requires mutual endpoint-CA
 * authentication, verifies independent SHA-256 leaf pins, enforces ALPN,
 * and exchanges the complete deployment/request/role greeting *inside*
 * encrypted TLS. No plaintext screen or input is ever written to Relay.
 *
 * This layer is NOT a consent/Authority grant. The session owner MUST
 * require fresh local consent and a live paired Authority lease before
 * opening it, and continuously before EVERY media or input operation.
 * HostRemoteSession creates these channels only after paired Authority
 * authorization and explicit, current on-device user consent.
 */
internal class HostE2eServer private constructor(
    private val wire: HostProductDataTransport,
    private val secure: RecordStream,
    val kind: HostProductDataTransport.Kind,
) : AutoCloseable {
    /** Ciphertext currently queued by the outer Relay WebSocket. */
    fun outboundBufferedBytes(): Long = wire.outboundBufferedBytes()

    fun sendProtected(bytes: ByteArray) {
        require(kind == HostProductDataTransport.Kind.MEDIA)
        secure.write(bytes)
    }

    fun readProtected(count: Int): ByteArray {
        require(kind == HostProductDataTransport.Kind.INPUT ||
            kind == HostProductDataTransport.Kind.FILES)
        require(count in 1..16_384)
        return secure.readExactly(count)
    }

    fun sendProtectedInputReply(bytes: ByteArray) {
        require(kind == HostProductDataTransport.Kind.INPUT)
        secure.write(bytes)
    }

    /** Existing ERF1 channel; never shares record framing with media/input. */
    fun sendProtectedFile(bytes: ByteArray) {
        require(kind == HostProductDataTransport.Kind.FILES)
        secure.write(bytes)
    }

    /** Nonblocking transport abort to revoke a session from the UI thread. */
    fun abort() {
        wire.close()
    }

    override fun close() {
        secure.close()
        wire.close()
    }

    companion object {
        private fun x509(data: ByteArray): X509Certificate {
            require(data.isNotEmpty() && data.size <= 16_384)
            val cert = CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(data)) as X509Certificate
            require(cert.encoded.contentEquals(data)) { "Noncanonical E2E certificate" }
            return cert
        }

        private fun hash(data: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(data)

        fun connect(
            context: Context,
            origin: String,
            requestId: String,
            viewerId: String,
            hostId: String,
            trusted: HostDeploymentTrust.Verified,
            pins: HostAuthorityPeerPins.Pins,
            kind: HostProductDataTransport.Kind,
            onPhase: (String) -> Unit = {},
        ): HostE2eServer {
            require(origin == RelaySettings.canonicalOrigin(origin))
            require(requestId.matches(Regex("[0-9a-f]{64}")) && requestId.any { it != '0' })
            require(viewerId.matches(Regex("[1-9][0-9]{8}")) &&
                hostId.matches(Regex("[1-9][0-9]{8}")) && viewerId != hostId)
            require(trusted.deploymentId.size == 32 &&
                trusted.deploymentId.any { it.toInt() != 0 })
            require(pins.viewerSha256.size == 32 && pins.hostSha256.size == 32 &&
                pins.viewerSha256.any { it.toInt() != 0 } &&
                pins.hostSha256.any { it.toInt() != 0 } &&
                !pins.viewerSha256.contentEquals(pins.hostSha256))
            onPhase("Loading pinned Android E2E TLS identity")
            return HostTlsProvisioning(context.applicationContext)
                .withVerifiedClientIdentity(hostId, trusted) { hostCert, hostKey, der ->
                    require(MessageDigest.isEqual(hash(der), pins.hostSha256)) {
                        "Local E2E Host certificate pin mismatch"
                    }
                    val endpointCA = x509(trusted.endpointCa)
                    endpointCA.checkValidity()
                    require(endpointCA.basicConstraints >= 0)
                    endpointCA.verify(endpointCA.publicKey)
                    val crypto = BouncyCastleProvider()
                    val provider = BouncyCastleJsseProvider(crypto)
                    val trust = KeyStore.getInstance(KeyStore.getDefaultType())
                    trust.load(null, null)
                    trust.setCertificateEntry("eloneal-endpoint-ca", endpointCA)
                    val managers = TrustManagerFactory.getInstance("PKIX", provider)
                    managers.init(trust)
                    val identity = HostKeyManager(hostCert, hostKey)
                    val ssl = SSLContext.getInstance("TLSv1.3", provider).apply {
                        init(arrayOf<KeyManager>(identity), managers.trustManagers, SecureRandom())
                    }
                    val engine = ssl.createSSLEngine()
                    engine.useClientMode = false
                    engine.needClientAuth = true
                    engine.enabledProtocols = arrayOf("TLSv1.3")
                    val alpn = when (kind) {
                        HostProductDataTransport.Kind.MEDIA -> "eloneal-product-e2e-v1"
                        HostProductDataTransport.Kind.INPUT -> "eloneal-input-e2e-v1"
                        HostProductDataTransport.Kind.FILES -> "eloneal-files-e2e-v1"
                    }
                    engine.sslParameters = engine.sslParameters.apply {
                        protocols = arrayOf("TLSv1.3")
                        needClientAuth = true
                        applicationProtocols = arrayOf(alpn)
                    }
                    onPhase("Opening authenticated Relay product WebSocket")
                    val wire = HostProductDataTransport.connect(
                        context, origin, requestId, kind,
                        onPhase = onPhase,
                    )
                    try {
                        onPhase("Relay proof sent; beginning mutual E2E TLS 1.3")
                        val record = RecordStream(engine, wire)
                        record.handshake()
                        onPhase("Mutual E2E TLS handshake completed; validating peer pins")
                        val peer = engine.session.peerCertificates
                        require(peer.size == 1 && peer[0].encoded.size in 1..16_384 &&
                            MessageDigest.isEqual(hash(peer[0].encoded), pins.viewerSha256)
                        ) { "Wrong E2E Viewer certificate pin" }
                        val local = engine.session.localCertificates
                        require(local != null && local.size == 1 &&
                            MessageDigest.isEqual(hash(local[0].encoded), pins.hostSha256)
                        ) { "Wrong E2E Host certificate pin" }
                        require(engine.session.protocol == "TLSv1.3" &&
                            engine.applicationProtocol == alpn
                        ) { "E2E TLS version or ALPN mismatch" }

                        val greeting = ByteArray(87)
                        (when (kind) {
                            HostProductDataTransport.Kind.MEDIA -> "ERD1"
                            HostProductDataTransport.Kind.INPUT -> "ERI1"
                            HostProductDataTransport.Kind.FILES -> "ERF1"
                        }).toByteArray(Charsets.US_ASCII).copyInto(greeting, 0)
                        trusted.deploymentId.copyInto(greeting, 4)
                        for (i in 0 until 32) {
                            greeting[36 + i] = requestId.substring(i * 2, i * 2 + 2)
                                .toInt(16).toByte()
                        }
                        viewerId.toByteArray(Charsets.US_ASCII).copyInto(greeting, 68)
                        hostId.toByteArray(Charsets.US_ASCII).copyInto(greeting, 77)
                        greeting[86] = 0 // Android Host role
                        onPhase("Exchanging protected E2E request/role greetings")
                        record.write(greeting)
                        val other = greeting.clone().apply { this[86] = 1 }
                        require(record.readExactly(87).contentEquals(other)) {
                            "E2E deployment/request/role greeting mismatch"
                        }
                        wire.setLongLived()
                        onPhase("Pinned E2E TLS and request/role context verified")
                        HostE2eServer(wire, record, kind)
                    } catch (e: Exception) {
                        wire.close()
                        throw e
                    }
                }
        }
    }

    /** Explicit single-leaf Ed25519 TLS SERVER identity for BCJSSE. */
    private class HostKeyManager(
        private val leaf: X509Certificate,
        private val key: PrivateKey,
    ) : BCX509ExtendedKeyManager() {
        private val alias = "eloneal-e2e-host-ed25519"
        private val serverKey = object : BCX509Key {
            override fun getKeyType(): String = "Ed25519"
            override fun getCertificateChain(): Array<X509Certificate> = arrayOf(leaf)
            override fun getPrivateKey(): PrivateKey = this@HostKeyManager.key
        }

        private fun suitable(types: Array<out String>?, issuers: Array<out Principal>?): Boolean =
            types?.any { it.equals("Ed25519", ignoreCase = true) } == true &&
                (issuers.isNullOrEmpty() || issuers.any { it == leaf.issuerX500Principal })

        override fun chooseServerKeyBC(
            keyTypes: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?,
        ): BCX509Key? = if (suitable(keyTypes, issuers)) serverKey else null

        override fun chooseEngineServerKeyBC(
            keyTypes: Array<out String>?, issuers: Array<out Principal>?, engine: SSLEngine?,
        ): BCX509Key? = if (suitable(keyTypes, issuers)) serverKey else null

        override fun chooseClientKeyBC(
            keyTypes: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?,
        ): BCX509Key? = null

        override fun chooseEngineClientKeyBC(
            keyTypes: Array<out String>?, issuers: Array<out Principal>?, engine: SSLEngine?,
        ): BCX509Key? = null

        override fun chooseServerAlias(
            keyType: String?, issuers: Array<out Principal>?, socket: Socket?,
        ): String? = if (suitable(keyType?.let { arrayOf(it) }, issuers)) alias else null

        override fun chooseEngineServerAlias(
            keyType: String?, issuers: Array<out Principal>?, engine: SSLEngine?,
        ): String? = if (suitable(keyType?.let { arrayOf(it) }, issuers)) alias else null

        override fun getServerAliases(
            keyType: String?, issuers: Array<out Principal>?,
        ): Array<String>? = if (suitable(keyType?.let { arrayOf(it) }, issuers))
            arrayOf(alias) else null

        override fun chooseClientAlias(
            keyTypes: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?,
        ): String? = null

        override fun chooseEngineClientAlias(
            keyTypes: Array<out String>?, issuers: Array<out Principal>?, engine: SSLEngine?,
        ): String? = null

        override fun getClientAliases(
            keyType: String?, issuers: Array<out Principal>?,
        ): Array<String>? = null

        override fun getCertificateChain(alias: String?): Array<X509Certificate>? =
            if (alias == this.alias) arrayOf(leaf) else null

        override fun getPrivateKey(alias: String?): PrivateKey? =
            if (alias == this.alias) key else null

        override fun getKeyBC(keyType: String?, alias: String?): BCX509Key? =
            if (alias == this.alias && keyType.equals("Ed25519", ignoreCase = true))
                serverKey else null
    }

    /**
     * Blocking TLS 1.3 record adapter. SSL engine buffers are bounded; the
     * only transport bytes below this layer are WebSocket binary ciphertext.
     * Each Host channel owns one engine, one reader and one writer thread.
     */
    private class RecordStream(
        private val engine: SSLEngine,
        private val wire: HostProductDataTransport,
    ) : AutoCloseable {
        private val empty = ByteBuffer.allocate(0)
        private val networkIn = ByteBuffer.allocate(64 * 1024).apply { flip() }
        private val networkOut = ByteBuffer.allocate(64 * 1024)
        private val plainIn = ByteBuffer.allocate(64 * 1024).apply { flip() }
        private var handshakeBegun = false

        fun handshake() {
            // TLS 1.3 can re-enter NEED_WRAP/NEED_UNWRAP while draining
            // post-handshake records. Never trigger a new renegotiation.
            if (!handshakeBegun) {
                engine.beginHandshake()
                handshakeBegun = true
            }
            var turns = 0
            while (true) {
                if (++turns > 10_000) throw IOException("E2E TLS handshake did not finish")
                when (engine.handshakeStatus) {
                    SSLEngineResult.HandshakeStatus.NEED_TASK -> tasks()
                    SSLEngineResult.HandshakeStatus.NEED_WRAP -> wrap(empty)
                    SSLEngineResult.HandshakeStatus.NEED_UNWRAP -> unwrap(true)
                    SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING,
                    SSLEngineResult.HandshakeStatus.FINISHED -> return
                    else -> {
                        // Android's public SSLEngineResult.HandshakeStatus may
                        // omit NEED_UNWRAP_AGAIN. Handle it by name so this
                        // source also compiles against the Android SDK stubs.
                        if (engine.handshakeStatus.name == "NEED_UNWRAP_AGAIN") {
                            unwrap(false)
                        } else {
                            throw IOException("Unsupported E2E TLS handshake state")
                        }
                    }
                }
            }
        }

        private fun tasks() {
            while (true) {
                val task = engine.delegatedTask ?: break
                task.run()
            }
        }

        private fun refill() {
            networkIn.compact()
            try {
                require(networkIn.remaining() >= 16 * 1024) {
                    "E2E TLS record buffer exhausted"
                }
                val data = ByteArray(16 * 1024)
                val count = wire.input.read(data, 0, data.size)
                if (count < 1) throw IOException("E2E stream ended during TLS read")
                networkIn.put(data, 0, count)
            } finally {
                networkIn.flip()
            }
        }

        private fun unwrap(requireInput: Boolean = true): Int {
            // TLS 1.3 may require NEED_UNWRAP_AGAIN with zero encrypted
            // input while processing handshake state internally.
            if (requireInput && !networkIn.hasRemaining()) refill()
            plainIn.compact()
            val result: SSLEngineResult
            try {
                result = engine.unwrap(networkIn, plainIn)
            } finally {
                plainIn.flip()
            }
            when (result.status) {
                SSLEngineResult.Status.OK -> Unit
                SSLEngineResult.Status.BUFFER_UNDERFLOW -> refill()
                SSLEngineResult.Status.BUFFER_OVERFLOW ->
                    throw IOException("E2E plaintext record exceeds 64 KiB")
                SSLEngineResult.Status.CLOSED -> throw IOException("E2E TLS peer closed")
            }
            return result.bytesProduced()
        }

        private fun wrap(data: ByteBuffer) {
            networkOut.clear()
            val result = engine.wrap(data, networkOut)
            when (result.status) {
                SSLEngineResult.Status.OK -> Unit
                SSLEngineResult.Status.BUFFER_OVERFLOW ->
                    throw IOException("E2E TLS output record exceeded 64 KiB")
                SSLEngineResult.Status.BUFFER_UNDERFLOW ->
                    throw IOException("Invalid E2E TLS output state")
                SSLEngineResult.Status.CLOSED -> throw IOException("E2E TLS channel closed")
            }
            networkOut.flip()
            if (networkOut.hasRemaining()) {
                val bytes = ByteArray(networkOut.remaining())
                networkOut.get(bytes)
                try {
                    wire.output.write(bytes)
                } finally {
                    bytes.fill(0)
                }
            }
        }

        fun readExactly(count: Int): ByteArray {
            require(count in 1..65_536)
            val result = ByteArray(count)
            var copied = 0
            while (copied < count) {
                if (plainIn.hasRemaining()) {
                    val n = minOf(plainIn.remaining(), count - copied)
                    plainIn.get(result, copied, n)
                    copied += n
                } else {
                    if (engine.handshakeStatus != SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING)
                        handshake()
                    unwrap()
                }
            }
            return result
        }

        fun write(data: ByteArray) {
            val src = ByteBuffer.wrap(data)
            while (src.hasRemaining()) {
                if (engine.handshakeStatus != SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING)
                    handshake()
                val before = src.position()
                wrap(src)
                if (src.position() == before) throw IOException("E2E TLS writer made no progress")
            }
        }

        override fun close() {
            try {
                engine.closeOutbound()
                wrap(empty)
            } catch (_: Exception) {
                // Transport shutdown is final; never retry a stale TLS stream.
            } finally {
                wire.close()
            }
        }
    }
}
