package ru.eloneal.remote.host

import android.content.Context
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.jsse.BCX509ExtendedKeyManager
import org.bouncycastle.jsse.BCX509Key
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.Proxy
import java.net.Socket
import java.net.URI
import java.security.KeyStore
import java.security.Principal
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory

/**
 * Read-only, mutually authenticated query for current peer certificate pins.
 * It authenticates an Android Host to Authority with the already issued leaf,
 * but NEVER supplies consent, a session lease, capture, or remote control.
 */
internal class HostAuthorityPeerPins(context: Context) {
    private val app = context.applicationContext

    data class Pins(val viewerSha256: ByteArray, val hostSha256: ByteArray)

    fun fetch(
        hostId: String,
        requesterId: String,
        requestId: String,
        trusted: HostDeploymentTrust.Verified,
    ): Pins {
        require(validId(hostId) && validId(requesterId) && hostId != requesterId) {
            "Invalid consent participants"
        }
        require(requestId.matches(Regex("[0-9a-f]{64}"))) { "Invalid request ID" }
        require(trusted.deploymentId.size == 32 && trusted.deploymentId.any { it.toInt() != 0 })
        val requestBytes = ByteArray(32) { index ->
            requestId.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
        require(requestBytes.any { it.toInt() != 0 })
        val payload = requestBytes +
            requesterId.toByteArray(Charsets.US_ASCII) +
            hostId.toByteArray(Charsets.US_ASCII)
        check(payload.size == 50)

        return HostTlsProvisioning(app).withVerifiedClientIdentity(hostId, trusted) {
                certificate, privateKey, certBytes ->
            val client = clientContext(
                trusted.authorityHttpsRoot, certificate, privateKey,
            )
            val response = post(
                client, trusted.authorityOrigin, "/v1/tls/pins", payload, 146,
                certBytes,
            )
            require(response.size == 146 &&
                response.copyOfRange(0, 32).contentEquals(trusted.deploymentId) &&
                response.copyOfRange(32, 82).contentEquals(payload)
            ) { "Wrong Authority response context" }
            val viewer = response.copyOfRange(82, 114)
            val host = response.copyOfRange(114, 146)
            require(
                viewer.any { it.toInt() != 0 } &&
                host.any { it.toInt() != 0 } &&
                !viewer.contentEquals(host) &&
                host.contentEquals(sha256(certBytes))
            ) { "Authority returned a mismatched host certificate" }
            Pins(viewer, host)
        }
    }

    /**
     * Authenticated Authority commands are deliberately separate from peer
     * pin discovery. Only callers with a previously verified exact request
     * context may build the 211-byte authorization frames.
     */
    fun sessionCommand(
        hostId: String,
        trusted: HostDeploymentTrust.Verified,
        frame: ByteArray,
    ): ByteArray {
        require(validId(hostId) && frame.size == 211 &&
            frame[0].toInt() in 1..3) { "Invalid Authority command frame" }
        require(frame.copyOfRange(1, 33).contentEquals(trusted.deploymentId)) {
            "Authority command deployment mismatch"
        }
        require(frame.copyOfRange(74, 83).contentEquals(hostId.toByteArray(Charsets.US_ASCII))) {
            "Authority command Host ID mismatch"
        }
        return HostTlsProvisioning(app).withVerifiedClientIdentity(hostId, trusted) {
                certificate, privateKey, certBytes ->
            val client = clientContext(trusted.authorityHttpsRoot, certificate, privateKey)
            require(frame.copyOfRange(115, 147).contentEquals(sha256(certBytes))) {
                "Authority command Host certificate pin mismatch"
            }
            post(client, trusted.authorityOrigin, "/v1/session/authorize",
                frame, if (frame[0].toInt() == 3) 0 else 278, certBytes)
        }
    }

    private data class ClientTls(
        val context: SSLContext,
        val identity: PinnedHostClientKeyManager,
    )

    private fun clientContext(
        privateRootDER: ByteArray,
        leaf: X509Certificate,
        privateKey: PrivateKey,
    ): ClientTls {
        val root = parseCertificate(privateRootDER)
        root.checkValidity()
        require(root.basicConstraints >= 0) { "Authority root is not a CA" }
        root.verify(root.publicKey)
        val crypto = BouncyCastleProvider()
        val jsse = BouncyCastleJsseProvider(crypto)

        val trustStore = KeyStore.getInstance(KeyStore.getDefaultType())
        trustStore.load(null, null)
        trustStore.setCertificateEntry("authority-https-root", root)
        val trust = TrustManagerFactory.getInstance("PKIX", jsse)
        trust.init(trustStore)

        // Use the BCJSSE-native key manager interface. An ordinary Java
        // X509ExtendedKeyManager is wrapped by BCJSSE, where key-type and
        // credential selection can fail even with a valid Ed25519 leaf.
        // Only offer the locally verified identity requested by Authority.
        val identity = PinnedHostClientKeyManager(leaf, privateKey)
        val context = SSLContext.getInstance("TLSv1.3", jsse).apply {
            init(arrayOf<KeyManager>(identity), trust.trustManagers, SecureRandom())
        }
        return ClientTls(context, identity)
    }

    /**
     * BCJSSE-native key manager. The ordinary X509ExtendedKeyManager
     * wrapper failed to present our Ed25519 certificate on TLS 1.3.
     *
     * This single-host credential is never offered for a server role or
     * for a different key type/issuer. TLS signature algorithm validation
     * and certificate verification remain the provider's responsibility.
     */
    private class PinnedHostClientKeyManager(
        private val leaf: X509Certificate,
        private val hostTlsSigningKey: PrivateKey,
    ) : BCX509ExtendedKeyManager() {
        @Volatile var clientKeyRequested = false
            private set
        @Volatile var clientKeySelected = false
            private set

        private val chosenKey: BCX509Key = object : BCX509Key {
            override fun getKeyType(): String = "Ed25519"
            override fun getCertificateChain(): Array<X509Certificate> = arrayOf(leaf)
            // Do not refer to "privateKey" here: it resolves this getter
            // recursively inside BCX509Key and crashes with StackOverflowError.
            override fun getPrivateKey(): PrivateKey =
                this@PinnedHostClientKeyManager.hostTlsSigningKey
        }

        init {
            // Different Bouncy Castle JCA configurations may name this
            // private key Ed25519 or EdDSA; the exact public key and leaf
            // were already matched by HostTlsProvisioning.
            require(hostTlsSigningKey.algorithm.equals("Ed25519", ignoreCase = true) ||
                hostTlsSigningKey.algorithm.equals("EdDSA", ignoreCase = true)
            ) { "Android TLS private key is not Ed25519" }
            leaf.checkValidity()
            require(leaf.basicConstraints < 0 && leaf.keyUsage?.getOrNull(0) == true &&
                leaf.extendedKeyUsage?.contains("1.3.6.1.5.5.7.3.2") == true
            ) { "Android client certificate is not valid for mTLS" }
        }

        private fun offered(
            keyTypes: Array<out String>?,
            issuers: Array<out Principal>?,
        ): Boolean =
            keyTypes?.any { it.equals("Ed25519", ignoreCase = true) } == true &&
                (issuers.isNullOrEmpty() || issuers.any {
                    it == leaf.issuerX500Principal
                })

        override fun chooseClientKeyBC(
            keyTypes: Array<out String>?,
            issuers: Array<out Principal>?,
            socket: Socket?,
        ): BCX509Key? {
            clientKeyRequested = true
            if (!offered(keyTypes, issuers)) return null
            clientKeySelected = true
            return chosenKey
        }

        override fun chooseEngineClientKeyBC(
            keyTypes: Array<out String>?,
            issuers: Array<out Principal>?,
            engine: SSLEngine?,
        ): BCX509Key? {
            clientKeyRequested = true
            if (!offered(keyTypes, issuers)) return null
            clientKeySelected = true
            return chosenKey
        }

        override fun chooseClientAlias(
            keyType: Array<out String>?,
            issuers: Array<out Principal>?,
            socket: Socket?,
        ): String? {
            clientKeyRequested = true
            if (!offered(keyType, issuers)) return null
            clientKeySelected = true
            return ALIAS
        }

        override fun chooseEngineClientAlias(
            keyType: Array<out String>?,
            issuers: Array<out Principal>?,
            engine: SSLEngine?,
        ): String? {
            clientKeyRequested = true
            if (!offered(keyType, issuers)) return null
            clientKeySelected = true
            return ALIAS
        }

        override fun getClientAliases(
            keyType: String?,
            issuers: Array<out Principal>?,
        ): Array<String>? =
            if (offered(keyType?.let { arrayOf(it) }, issuers)) arrayOf(ALIAS) else null

        override fun getCertificateChain(alias: String?): Array<X509Certificate>? =
            if (alias == ALIAS) arrayOf(leaf) else null

        override fun getPrivateKey(alias: String?): PrivateKey? =
            if (alias == ALIAS) hostTlsSigningKey else null

        override fun chooseServerAlias(
            keyType: String?,
            issuers: Array<out Principal>?,
            socket: Socket?,
        ): String? = null

        override fun chooseEngineServerAlias(
            keyType: String?,
            issuers: Array<out Principal>?,
            engine: SSLEngine?,
        ): String? = null

        override fun getServerAliases(
            keyType: String?,
            issuers: Array<out Principal>?,
        ): Array<String>? = null

        override fun getKeyBC(keyType: String?, alias: String?): BCX509Key? =
            if (alias == ALIAS && keyType.equals("Ed25519", ignoreCase = true))
                chosenKey else null

        companion object { private const val ALIAS = "eloneal-android-host-ed25519" }
    }

    private fun post(
        client: ClientTls,
        origin: String,
        path: String,
        body: ByteArray,
        expectedSize: Int,
        expectedClientLeaf: ByteArray,
    ): ByteArray {
        require(path == "/v1/tls/pins" || path == "/v1/session/authorize")
        if (path == "/v1/tls/pins") {
            require(body.size == 50 && expectedSize == 146)
        } else {
            require(body.size == 211 && body[0].toInt() in 1..3)
            require(expectedSize == if (body[0].toInt() == 3) 0 else 278)
        }
        require(RelaySettings.canonicalOrigin(origin) == origin)
        require(URI(origin).scheme == "https")
        val connection = URI(origin + path).toURL().openConnection(Proxy.NO_PROXY) as HttpsURLConnection
        connection.sslSocketFactory = Tls13OnlyFactory(client.context.socketFactory)
        // Android's default HTTPS hostname verifier is not replaced.
        connection.instanceFollowRedirects = false
        connection.connectTimeout = 2_000
        connection.readTimeout = 3_000
        connection.useCaches = false
        connection.requestMethod = "POST"
        connection.doOutput = true
        connection.setRequestProperty("Content-Type", "application/octet-stream")
        connection.setRequestProperty("Accept", "application/octet-stream")
        connection.setRequestProperty("Cache-Control", "no-store")
        connection.setFixedLengthStreamingMode(body.size)
        try {
            connection.outputStream.use { it.write(body) }
            val status = connection.responseCode
            val successStatus = if (path == "/v1/session/authorize" &&
                body[0].toInt() == 3) 204 else 200
            if (status != successStatus) {
                // A stored certificate does not prove that TLS offered it to
                // Authority. Only describe the *actual* local TLS chain used
                // by this connection; never expose cert/key bytes or weaken
                // the server's 403 rejection.
                val clientEvidence = try {
                    val sentChain = connection.localCertificates
                    when {
                        sentChain == null || sentChain.isEmpty() ->
                            "no client certificate sent"
                        sentChain.size != 1 ->
                            "unexpected client chain length: ${sentChain.size}"
                        sentChain[0].encoded.contentEquals(expectedClientLeaf) ->
                            "expected Android certificate sent"
                        else -> "different client certificate sent"
                    }
                } catch (_: Exception) {
                    "could not inspect sent client certificate"
                }
                val operation = if (path == "/v1/tls/pins") "peer pins" else "session authorization"
                error("Authority " + operation + " HTTP $status ($clientEvidence; " +
                    "key requested=${client.identity.clientKeyRequested}, " +
                    "key selected=${client.identity.clientKeySelected})")
            }
            if (successStatus == 204) {
                // Successful Stop returns no body. Never treat it as a grant.
                require(connection.contentLengthLong <= 0L) {
                    "Unexpected Authority Stop response body"
                }
                return ByteArray(0)
            }
            require(connection.contentType?.trim()?.equals("application/octet-stream", true) == true) {
                "Authority returned an unexpected content type"
            }
            return connection.inputStream.use { readExactly(it, expectedSize) }
        } finally {
            connection.disconnect()
        }
    }

    private fun readExactly(input: InputStream, size: Int): ByteArray {
        require(size == 146 || size == 278)
        val output = ByteArrayOutputStream()
        val block = ByteArray(256)
        while (true) {
            val read = input.read(block)
            if (read < 0) break
            require(output.size() + read <= size) { "Authority response too large" }
            output.write(block, 0, read)
        }
        return output.toByteArray().also { require(it.size == size) }
    }

    private fun parseCertificate(bytes: ByteArray): X509Certificate {
        require(bytes.isNotEmpty() && bytes.size <= 16_384)
        return (CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate)
            .also { require(it.encoded.contentEquals(bytes)) { "Noncanonical Authority CA" } }
    }

    private fun sha256(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

    private class Tls13OnlyFactory(private val delegate: SSLSocketFactory) : SSLSocketFactory() {
        override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites
        override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites
        private fun restrict(socket: Socket): Socket {
            require(socket is SSLSocket && "TLSv1.3" in socket.supportedProtocols.toSet()) {
                "Authority TLS 1.3 is unavailable"
            }
            socket.enabledProtocols = arrayOf("TLSv1.3")
            return socket
        }
        override fun createSocket(): Socket = restrict(delegate.createSocket())
        override fun createSocket(s: Socket, host: String, port: Int, autoClose: Boolean): Socket =
            restrict(delegate.createSocket(s, host, port, autoClose))
        override fun createSocket(host: String, port: Int): Socket = restrict(delegate.createSocket(host, port))
        override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
            restrict(delegate.createSocket(host, port, localHost, localPort))
        override fun createSocket(host: InetAddress, port: Int): Socket =
            restrict(delegate.createSocket(host, port))
        override fun createSocket(host: InetAddress, port: Int, localHost: InetAddress, localPort: Int): Socket =
            restrict(delegate.createSocket(host, port, localHost, localPort))
    }

    companion object {
        private fun validId(text: String) = text.matches(Regex("[1-9][0-9]{8}"))
    }
}
