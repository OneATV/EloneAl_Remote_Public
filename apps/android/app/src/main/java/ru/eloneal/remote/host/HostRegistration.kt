package ru.eloneal.remote.host

import android.content.Context
import android.util.Base64
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.Proxy
import java.net.URI
import javax.net.ssl.HttpsURLConnection

/**
 * Implements the existing apps/agent/src/registration.rs challenge protocol.
 * Registration is identity only: it does not start presence, receive sessions,
 * provision Authority mTLS credentials, or authorize remote control.
 */
internal class HostRegistration(context: Context) {
    private val identity = HostIdentity(context.applicationContext)
    data class Result(val deviceId: String, val created: Boolean)

    fun register(origin: String): Result {
        require(RelaySettings.canonicalOrigin(origin) == origin) { "Canonical Relay URL required" }
        val hostname = URI(origin).host ?: error("Missing Relay hostname")
        val hello = json(request(origin, "/v1/hello", null, 200).second, HELLO_FIELDS)
        require(hello.getString("name") == "eloneal-remote" &&
            hello.getString("server_identity") == hostname &&
            hello.getString("version") in ACCEPTED_VERSIONS &&
            hello.getBoolean("registration_enabled") &&
            !hello.getBoolean("remote_access_enabled")
        ) { "Relay Hello identity or registration capability rejected" }

        return identity.withRegistrationKey { key ->
            val publicKey = base64Url(key.generatePublicKey().encoded)
            val challenge = json(
                request(
                    origin, "/v1/devices/challenge",
                    JSONObject().put("public_key", publicKey), 200,
                ).second, CHALLENGE_FIELDS,
            )
            val challengeId = challenge.getString("challenge_id")
            val nonce = challenge.getString("nonce")
            require(challenge.getString("server_identity") == hostname &&
                challenge.getInt("expires_in_seconds") == 60 &&
                challengeId.matches(Regex("[0-9a-f]{32}"))
            ) { "Invalid server registration challenge" }
            val nonceBytes = Base64.decode(
                nonce, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING,
            )
            require(nonceBytes.size == 32 && base64Url(nonceBytes) == nonce) {
                "Invalid server registration nonce"
            }
            val transcript = listOf(
                "EloneAl-Remote/quick-register/v1", hostname, challengeId, nonce, publicKey,
            ).joinToString("\n").toByteArray(Charsets.UTF_8)
            val signer = Ed25519Signer()
            signer.init(true, key)
            signer.update(transcript, 0, transcript.size)
            val signature = base64Url(signer.generateSignature())
            val (status, body) = request(
                origin, "/v1/devices/register",
                JSONObject().put("challenge_id", challengeId)
                    .put("public_key", publicKey)
                    .put("signature", signature),
                200, 201,
            )
            val reply = json(body, REGISTRATION_FIELDS)
            val id = reply.getString("device_id")
            val created = reply.getBoolean("created")
            require(id.matches(Regex("[1-9][0-9]{8}")) &&
                ((created && status == 201) || (!created && status == 200))
            ) { "Invalid device ID or registration status from Relay" }
            Result(id, created)
        }
    }

    private fun request(
        origin: String, path: String, body: JSONObject?, vararg expected: Int,
    ): Pair<Int, ByteArray> {
        val url = URI(origin + path).toURL()
        val connection = url.openConnection(Proxy.NO_PROXY) as HttpsURLConnection
        connection.instanceFollowRedirects = false
        connection.connectTimeout = 5000
        connection.readTimeout = 10000
        connection.useCaches = false
        connection.setRequestProperty("Accept", "application/json")
        connection.setRequestProperty("Cache-Control", "no-store")
        try {
            if (body == null) {
                connection.requestMethod = "GET"
            } else {
                connection.requestMethod = "POST"
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/json")
                val bytes = body.toString().toByteArray(Charsets.UTF_8)
                require(bytes.size <= 2048) { "Registration request too large" }
                connection.outputStream.use { it.write(bytes) }
            }
            val status = connection.responseCode
            require(status in expected) { "Relay returned HTTP $status" }
            require(connection.contentType?.substringBefore(';')?.trim() == "application/json") {
                "Relay returned an unexpected content type"
            }
            val response = connection.inputStream.use { limitedRead(it) }
            return status to response
        } finally {
            connection.disconnect()
        }
    }

    private fun limitedRead(stream: InputStream): ByteArray {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(512)
        while (true) {
            val count = stream.read(buffer)
            if (count < 0) break
            if (output.size() + count > 4096) error("Relay response exceeds 4096 bytes")
            output.write(buffer, 0, count)
        }
        return output.toByteArray()
    }

    private fun json(body: ByteArray, expected: Set<String>): JSONObject {
        val result = JSONObject(String(body, Charsets.UTF_8))
        val names = mutableSetOf<String>()
        val keys = result.keys()
        while (keys.hasNext()) names.add(keys.next())
        require(names == expected) { "Unexpected Relay response fields" }
        return result
    }

    private fun base64Url(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

    companion object {
        private val ACCEPTED_VERSIONS = setOf(
            "0.1.0-alpha.6", "0.1.0-alpha.7", "0.1.0-alpha.8", "0.1.0-alpha.9",
        )
        private val HELLO_FIELDS = setOf(
            "name", "version", "server_identity", "remote_access_enabled", "registration_enabled",
        )
        private val CHALLENGE_FIELDS = setOf(
            "challenge_id", "nonce", "server_identity", "expires_in_seconds",
        )
        private val REGISTRATION_FIELDS = setOf("device_id", "created")
    }
}
