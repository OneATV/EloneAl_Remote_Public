package ru.eloneal.remote.host

import android.content.Context
import android.util.Base64
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.Proxy
import java.net.URI
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection

/**
 * Read-only Android counterpart of the desktop trusted-deployment discovery.
 *
 * A public descriptor from the Relay is NOT a trust anchor by itself. It must
 * match the same descriptor fetched through the independently addressed,
 * system-CA-verified Authority endpoint. Previously pinned descriptors must
 * also match. Nothing here issues a client certificate or authorizes a session.
 */
internal class HostDeploymentTrust(context: Context) {
    private val preferences = context.applicationContext.getSharedPreferences(
        "eloneal-android-host-trusted-deployments-v1", Context.MODE_PRIVATE,
    )

    data class Verified(
        val authorityOrigin: String,
        val deploymentFingerprint: String,
        val authorityHttpsRoot: ByteArray,
        val endpointCa: ByteArray,
        val deploymentId: ByteArray,
    )

    private data class Deployment(
        val relayOrigin: String,
        val authorityOrigin: String,
        val authorityHttpsRoot: String,
        val endpointCa: String,
        val deploymentId: String,
    ) {
        fun encode(): String = JSONObject()
            .put("relay_origin", relayOrigin)
            .put("authority_origin", authorityOrigin)
            .put("authority_https_root", authorityHttpsRoot)
            .put("endpoint_ca", endpointCa)
            .put("deployment_id", deploymentId)
            .toString()
    }

    /**
     * Must run off Android's main thread. Pin only AFTER both independently
     * verified HTTPS responses agree, and never replace a changed pin.
     */
    fun verify(relayOrigin: String): Verified = synchronized(pinLock) {
        require(RelaySettings.canonicalOrigin(relayOrigin) == relayOrigin) {
            "Canonical saved Relay URL required"
        }
        val host = URI(relayOrigin).host ?: error("Relay DNS name is missing")
        val relayDescriptor = parse(readDescriptor(relayOrigin, 5000), relayOrigin)
        // The independent Authority hostname is derived from the user's saved
        // Relay hostname. Never follow an address supplied by the Relay.
        val independentOrigin = "https://authority.$host:43872"
        val independentDescriptor = parse(readDescriptor(independentOrigin, 3000), relayOrigin)
        check(relayDescriptor == independentDescriptor) {
            "Relay and independent Authority descriptors do not match"
        }

        val pinKey = "deployment-" + sha256Hex(relayOrigin.toByteArray(Charsets.UTF_8))
        val prior = preferences.getString(pinKey, null)
        if (prior != null) {
            val pinned = parse(prior.toByteArray(Charsets.UTF_8), relayOrigin)
            check(pinned == relayDescriptor) {
                "Trusted deployment changed; administrator recovery required"
            }
        } else {
            // A failed write is not a successful first-time trust decision.
            check(preferences.edit().putString(pinKey, relayDescriptor.encode()).commit()) {
                "Could not persist trusted deployment descriptor"
            }
        }
        Verified(
            authorityOrigin = relayDescriptor.authorityOrigin,
            deploymentFingerprint = sha256Hex(decode(relayDescriptor.deploymentId, 32)),
            authorityHttpsRoot = decode(relayDescriptor.authorityHttpsRoot, 16_384),
            endpointCa = decode(relayDescriptor.endpointCa, 16_384),
            deploymentId = decode(relayDescriptor.deploymentId, 32),
        )
    }

    private fun readDescriptor(origin: String, timeoutMs: Int): ByteArray {
        val url = URI(origin + "/v1/deployment").toURL()
        val connection = url.openConnection(Proxy.NO_PROXY) as HttpsURLConnection
        connection.instanceFollowRedirects = false
        connection.connectTimeout = timeoutMs
        connection.readTimeout = timeoutMs
        connection.useCaches = false
        connection.setRequestProperty("Accept", "application/json")
        connection.setRequestProperty("Cache-Control", "no-store")
        try {
            connection.requestMethod = "GET"
            require(connection.responseCode == 200) {
                "Deployment HTTPS endpoint returned HTTP ${connection.responseCode}"
            }
            require(connection.contentType?.trim()?.equals("application/json", true) == true) {
                "Deployment endpoint returned an unexpected content type"
            }
            return connection.inputStream.use { boundedRead(it) }
        } finally {
            connection.disconnect()
        }
    }

    private fun boundedRead(input: InputStream): ByteArray {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(4096)
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            require(output.size() + read <= 65_536) {
                "Deployment descriptor exceeds 64 KiB"
            }
            output.write(buffer, 0, read)
        }
        require(output.size() > 0) { "Empty deployment descriptor" }
        return output.toByteArray()
    }

    private fun parse(bytes: ByteArray, expectedRelay: String): Deployment {
        require(bytes.isNotEmpty() && bytes.size <= 65_536) { "Invalid descriptor size" }
        val json = JSONObject(String(bytes, Charsets.UTF_8))
        require(json.length() == FIELDS.size && FIELDS.all(json::has)) {
            "Invalid deployment descriptor fields"
        }
        fun string(name: String): String {
            val value = json.get(name)
            require(value is String) { "Invalid deployment $name" }
            return value
        }
        val relay = RelaySettings.canonicalOrigin(string("relay_origin"))
        val authority = RelaySettings.canonicalOrigin(string("authority_origin"))
        val expectedHost = URI(expectedRelay).host
        check(relay == expectedRelay && URI(authority).host == expectedHost) {
            "Deployment origin or Authority hostname mismatch"
        }
        val root = string("authority_https_root")
        val endpoint = string("endpoint_ca")
        requireRoot(root)
        requireRoot(endpoint)
        val deployment = string("deployment_id")
        val deploymentBytes = decode(deployment, 32)
        require(deploymentBytes.size == 32 && deploymentBytes.any { it.toInt() != 0 }) {
            "Invalid deployment identifier"
        }
        return Deployment(relay, authority, root, endpoint, deployment)
    }

    private fun requireRoot(encoded: String) {
        val der = decode(encoded, 16_384)
        val factory = CertificateFactory.getInstance("X.509")
        val certificate = factory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        require(certificate.basicConstraints >= 0) { "Deployment certificate is not a CA" }
        certificate.checkValidity()
        certificate.verify(certificate.publicKey)
        // Reject DER with an appended certificate or garbage. The X.509
        // parser alone may accept a valid certificate prefix.
        require(certificate.encoded.contentEquals(der)) {
            "Deployment CA certificate has a noncanonical encoding"
        }
    }

    private fun decode(text: String, maximum: Int): ByteArray {
        val value = Base64.decode(
            text, Base64.NO_PADDING or Base64.NO_WRAP or Base64.URL_SAFE,
        )
        require(value.isNotEmpty() && value.size <= maximum &&
            Base64.encodeToString(
                value, Base64.NO_PADDING or Base64.NO_WRAP or Base64.URL_SAFE,
            ) == text
        ) { "Invalid canonical base64url deployment data" }
        return value
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") {
            "%02x".format(it.toInt() and 0xff)
        }

    companion object {
        private val pinLock = Any()
        private val FIELDS = setOf(
            "relay_origin", "authority_origin", "authority_https_root",
            "endpoint_ca", "deployment_id",
        )
    }
}
