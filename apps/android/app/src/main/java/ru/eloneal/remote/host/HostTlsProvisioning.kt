package ru.eloneal.remote.host

import android.content.Context
import android.util.Base64
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.Proxy
import java.net.InetAddress
import java.net.Socket
import java.net.URI
import java.security.KeyStore
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.spec.PKCS8EncodedKeySpec
import org.bouncycastle.crypto.util.PrivateKeyInfoFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory

/**
 * Android counterpart of the desktop TLS provisioning step.
 *
 * Authority HTTPS is authenticated using ONLY the pinned private Authority
 * root from independently checked deployment metadata. The endpoint leaf is
 * then verified separately against the distinct pinned endpoint CA.
 *
 * A certificate is proof of device identity, NOT session approval, a media
 * channel, or permission to inject Accessibility gestures.
 */
internal class HostTlsProvisioning(context: Context) {
    private val application = context.applicationContext
    private val registration = HostIdentity(application)
    private val tlsIdentity = HostTlsIdentity(application)
    private val publicCache = application.getSharedPreferences(
        "eloneal-android-host-issued-tls-certificates-v1", Context.MODE_PRIVATE,
    )

    data class Status(val expiresAt: Long, val reused: Boolean)

    /**
     * Runs from a background worker only. Keeps the same TLS public key
     * across restarts, renewals and ordinary registration checks.
     */
    fun provision(
        relayOrigin: String,
        deviceId: String,
        trusted: HostDeploymentTrust.Verified,
    ): Status {
        require(RelaySettings.canonicalOrigin(relayOrigin) == relayOrigin)
        require(deviceId.matches(Regex("[1-9][0-9]{8}"))) { "Invalid device ID" }
        require(trusted.authorityOrigin == RelaySettings.canonicalOrigin(trusted.authorityOrigin))
        require(URI(trusted.authorityOrigin).host == URI(relayOrigin).host) {
            "Authority must use the Relay DNS hostname"
        }
        require(trusted.deploymentId.size == 32 && trusted.deploymentId.any { it.toInt() != 0 })

        return registration.withRegistrationKey { regKey ->
            val registrationPublic = regKey.generatePublicKey().encoded
            tlsIdentity.withKey(registrationPublic) { tlsKey ->
                val tlsPublic = tlsKey.generatePublicKey().encoded
                require(!tlsPublic.contentEquals(registrationPublic)) {
                    "Registration key and TLS key must differ"
                }
                val certificateCa = certificate(trusted.endpointCa)
                val cacheKey = "issued-" + sha256Hex(
                    trusted.deploymentId + deviceId.toByteArray(Charsets.US_ASCII) + tlsPublic,
                )
                val existing = publicCache.getString(cacheKey, null)
                if (existing != null) {
                    try {
                        val der = Base64.decode(existing, Base64.NO_WRAP)
                        val leaf = verifyLeaf(der, certificateCa, deviceId, tlsPublic)
                        if (leaf.notAfter.time - System.currentTimeMillis() > RENEW_BEFORE_MS) {
                            return@withKey Status(leaf.notAfter.time, reused = true)
                        }
                    } catch (_: Exception) {
                        // An invalid public cert is not accepted. The fixed
                        // TLS identity remains untouched; do not replace keys.
                    }
                }

                val ctx = pinnedAuthorityContext(trusted.authorityHttpsRoot)
                val prefix = deviceId.toByteArray(Charsets.US_ASCII) + registrationPublic
                check(prefix.size == 41)
                val nonce = post(ctx, trusted.authorityOrigin, "/v1/tls/challenge", prefix, 32)
                require(nonce.size == 32 && nonce.any { it.toInt() != 0 }) {
                    "Authority sent an invalid enrollment challenge"
                }
                val transcript = ByteArrayOutputStream().apply {
                    write(ENROLLMENT_DOMAIN)
                    write(deviceId.toByteArray(Charsets.US_ASCII))
                    write(trusted.deploymentId)
                    write(nonce)
                    write(registrationPublic)
                    write(tlsPublic)
                }.toByteArray()
                val regSignature = sign(regKey, transcript)
                val tlsSignature = sign(tlsKey, transcript)
                val completion = prefix + nonce + tlsPublic + regSignature + tlsSignature
                require(completion.size == 233) { "Invalid Authority enrollment frame" }

                val issuedDER = post(
                    ctx, trusted.authorityOrigin, "/v1/tls/complete", completion, 16_384,
                )
                val leaf = verifyLeaf(issuedDER, certificateCa, deviceId, tlsPublic)
                check(publicCache.edit().putString(
                    cacheKey, Base64.encodeToString(issuedDER, Base64.NO_WRAP),
                ).commit()) { "Issued TLS certificate could not be saved" }
                Status(leaf.notAfter.time, reused = false)
            }
        }
    }

    /**
     * TLS client certificate and signing key may only be accessed inside
     * an authenticated native operation. No new identity or certificate is
     * created for peer-pin lookups.
     */
    internal fun <T> withVerifiedClientIdentity(
        deviceId: String,
        trusted: HostDeploymentTrust.Verified,
        action: (X509Certificate, PrivateKey, ByteArray) -> T,
    ): T {
        require(deviceId.matches(Regex("[1-9][0-9]{8}")))
        require(trusted.deploymentId.size == 32)
        // IMPORTANT: both withRegistrationKey() and withKey() acquire
        // process-wide locks protecting the unwrapped seed. Neither lock
        // may be held across network I/O. The product Relay WebSocket's
        // challenge callback needs withRegistrationKey() to sign its proof:
        // holding the lock while waiting for that callback deadlocks the
        // proof and causes "Product Relay challenge/proof not completed".
        //
        // Materialize the already-verified certificate and its in-memory
        // JCA TLS signing key under the short-lived locks, then release
        // BOTH locks before invoking the caller (which may perform TLS I/O).
        val identity = registration.withRegistrationKey { registrationKey ->
            val regPublic = registrationKey.generatePublicKey().encoded
            tlsIdentity.withKey(regPublic) { tlsKey ->
                val tlsPublic = tlsKey.generatePublicKey().encoded
                require(!tlsPublic.contentEquals(regPublic))
                val cacheKey = "issued-" + sha256Hex(
                    trusted.deploymentId + deviceId.toByteArray(Charsets.US_ASCII) + tlsPublic,
                )
                val cached = publicCache.getString(cacheKey, null)
                    ?: error("No provisioned Android TLS certificate for this deployment")
                val der = Base64.decode(cached, Base64.NO_WRAP)
                val leaf = verifyLeaf(der, certificate(trusted.endpointCa), deviceId, tlsPublic)
                require(leaf.notAfter.time - System.currentTimeMillis() > RENEW_BEFORE_MS) {
                    "Android TLS certificate needs renewal"
                }
                val encoded = PrivateKeyInfoFactory.createPrivateKeyInfo(tlsKey).encoded
                try {
                    val key = KeyFactory.getInstance("Ed25519", BouncyCastleProvider())
                        .generatePrivate(PKCS8EncodedKeySpec(encoded))
                    Triple(leaf, key, der)
                } finally {
                    encoded.fill(0)
                }
            }
        }
        // No registration/TLS seed lock is held during user-supplied action.
        // The private key remains in native process memory and is never
        // serialized to preferences, logs, the UI, or the outer Relay.
        return action(identity.first, identity.second, identity.third)
    }

    private fun sign(key: Ed25519PrivateKeyParameters, message: ByteArray): ByteArray {
        val signer = Ed25519Signer()
        signer.init(true, key)
        signer.update(message, 0, message.size)
        return signer.generateSignature().also {
            check(it.size == 64) { "Invalid Ed25519 signature length" }
        }
    }

    private fun pinnedAuthorityContext(rootDer: ByteArray): SSLContext {
        val root = certificate(rootDer)
        root.checkValidity()
        require(root.basicConstraints >= 0) { "Authority HTTPS trust root is not a CA" }
        root.verify(root.publicKey)
        val store = KeyStore.getInstance(KeyStore.getDefaultType())
        store.load(null, null)
        store.setCertificateEntry("eloneal-authority-root", root)
        // Authority's HTTPS certificate is Ed25519. Some system Conscrypt
        // versions omit Ed25519 from TLS 1.3 ClientHello signature_algorithms,
        // making Go reject the handshake before certificate verification.
        // Select the BCJSSE implementation ONLY for this Authority channel.
        // Do not change global providers or the ordinary Android HTTPS/WSS
        // stack used for Relay registration and independent discovery.
        val jsse = BouncyCastleJsseProvider(BouncyCastleProvider())
        val managers = TrustManagerFactory.getInstance("PKIX", jsse)
        managers.init(store)
        return SSLContext.getInstance("TLSv1.3", jsse).apply {
            init(null, managers.trustManagers, SecureRandom())
        }
    }

    private fun post(
        context: SSLContext,
        authorityOrigin: String,
        endpoint: String,
        body: ByteArray,
        maximum: Int,
    ): ByteArray {
        require(endpoint == "/v1/tls/challenge" || endpoint == "/v1/tls/complete")
        val url = URI(authorityOrigin + endpoint).toURL()
        val connection = url.openConnection(Proxy.NO_PROXY) as HttpsURLConnection
        // BCJSSE's TLSv1.3 context can still negotiate older protocols.
        // Enforce TLS 1.3 on every socket, without any downgrade fallback.
        connection.sslSocketFactory = Tls13OnlySocketFactory(context.socketFactory)
        // Intentionally KEEP the platform's hostname verification.
        connection.instanceFollowRedirects = false
        connection.connectTimeout = 5000
        connection.readTimeout = 10000
        connection.useCaches = false
        connection.requestMethod = "POST"
        connection.doOutput = true
        connection.setRequestProperty("Content-Type", "application/octet-stream")
        connection.setRequestProperty("Accept", "application/octet-stream")
        connection.setFixedLengthStreamingMode(body.size)
        try {
            connection.outputStream.use { it.write(body) }
            require(connection.responseCode == 200) {
                "Authority denied TLS enrollment (HTTP ${connection.responseCode})"
            }
            require(connection.contentType?.trim()?.equals("application/octet-stream", true) == true) {
                "Authority sent an unexpected enrollment content type"
            }
            return connection.inputStream.use { input -> boundedRead(input, maximum) }
        } finally {
            connection.disconnect()
        }
    }

    /** Enforces TLS 1.3 even if a JSSE provider enables older protocols. */
    private class Tls13OnlySocketFactory(private val delegate: SSLSocketFactory) : SSLSocketFactory() {
        override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites
        override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

        private fun restrict(socket: Socket): Socket {
            require(socket is SSLSocket) { "Authority transport did not provide an SSL socket" }
            require("TLSv1.3" in socket.supportedProtocols.toSet()) {
                "Authority TLS provider does not support TLS 1.3"
            }
            socket.enabledProtocols = arrayOf("TLSv1.3")
            return socket
        }

        override fun createSocket(): Socket = restrict(delegate.createSocket())
        override fun createSocket(s: Socket, host: String, port: Int, autoClose: Boolean): Socket =
            restrict(delegate.createSocket(s, host, port, autoClose))
        override fun createSocket(host: String, port: Int): Socket =
            restrict(delegate.createSocket(host, port))
        override fun createSocket(
            host: String, port: Int, localHost: InetAddress, localPort: Int,
        ): Socket = restrict(delegate.createSocket(host, port, localHost, localPort))
        override fun createSocket(host: InetAddress, port: Int): Socket =
            restrict(delegate.createSocket(host, port))
        override fun createSocket(
            address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int,
        ): Socket = restrict(delegate.createSocket(address, port, localAddress, localPort))
    }

    private fun boundedRead(input: InputStream, maximum: Int): ByteArray {
        val result = ByteArrayOutputStream()
        val buffer = ByteArray(2048)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            require(result.size() + count <= maximum) { "Authority response exceeds size limit" }
            result.write(buffer, 0, count)
        }
        require(result.size() > 0) { "Empty Authority response" }
        return result.toByteArray()
    }

    private fun verifyLeaf(
        der: ByteArray,
        ca: X509Certificate,
        deviceId: String,
        tlsPublic: ByteArray,
    ): X509Certificate {
        require(der.isNotEmpty() && der.size <= 16_384)
        ca.checkValidity(Date())
        val leaf = certificate(der)
        leaf.checkValidity(Date())
        check(leaf.issuerX500Principal == ca.subjectX500Principal) {
            "Issued certificate is not from the expected CA"
        }
        leaf.verify(ca.publicKey)
        require(leaf.basicConstraints < 0) { "Endpoint leaf cannot be a CA" }
        require(leaf.keyUsage?.getOrNull(0) == true) {
            "Endpoint certificate must permit digital signatures"
        }
        val requiredUses = setOf("1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2")
        require(leaf.extendedKeyUsage?.containsAll(requiredUses) == true) {
            "Endpoint certificate has incorrect extended key usage"
        }
        val expectedDns = "er-$deviceId.invalid"
        val names = leaf.subjectAlternativeNames.orEmpty()
        require(names.any { it.size >= 2 && it[0] == 2 && it[1] == expectedDns }) {
            "Issued certificate is for a different device"
        }
        val info = SubjectPublicKeyInfo.getInstance(
            ASN1Primitive.fromByteArray(leaf.publicKey.encoded),
        )
        require(info.algorithm.algorithm.id == "1.3.101.112" &&
            info.publicKeyData.bytes.contentEquals(tlsPublic)
        ) { "Issued certificate contains a different TLS key" }
        return leaf
    }

    private fun certificate(der: ByteArray): X509Certificate {
        require(der.isNotEmpty() && der.size <= 16_384)
        val result = CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        require(result.encoded.contentEquals(der)) {
            "Noncanonical or trailing X.509 certificate bytes"
        }
        return result
    }

    private fun sha256Hex(input: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(input).joinToString("") {
            "%02x".format(it.toInt() and 0xff)
        }

    companion object {
        private val ENROLLMENT_DOMAIN =
            "EloneAlRemote/TLS-enrollment/1\u0000".toByteArray(Charsets.UTF_8)
        private const val RENEW_BEFORE_MS = 30L * 24L * 60L * 60L * 1000L
    }
}
