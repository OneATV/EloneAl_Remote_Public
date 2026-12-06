package ru.eloneal.remote.host

import android.content.Context
import java.net.URI
import java.util.Locale

/** Saved non-secret Relay origin and the ID registered with that exact origin. */
internal class RelaySettings(context: Context) {
    private val preferences =
        context.applicationContext.getSharedPreferences("eloneal-android-host-settings", Context.MODE_PRIVATE)

    fun savedOrigin(): String? = preferences.getString("relay_origin", null)

    fun cachedDeviceId(): String? {
        val origin = savedOrigin() ?: return null
        if (preferences.getString("registered_origin", null) != origin) return null
        return preferences.getString("device_id", null)
            ?.takeIf { it.matches(Regex("[1-9][0-9]{8}")) }
    }

    fun saveOrigin(input: String): String {
        val origin = canonicalOrigin(input)
        val editor = preferences.edit().putString("relay_origin", origin)
        if (origin != savedOrigin()) editor.remove("registered_origin").remove("device_id")
        check(editor.commit()) { "Could not save Relay address" }
        return origin
    }

    fun saveDeviceId(origin: String, id: String) {
        require(id.matches(Regex("[1-9][0-9]{8}"))) { "Invalid registered device ID" }
        require(savedOrigin() == origin) { "Relay address changed during registration" }
        check(preferences.edit().putString("registered_origin", origin)
            .putString("device_id", id).commit()) { "Could not save registered device ID" }
    }

    companion object {
        /**
         * Match the existing Rust HTTPS origin rules. The name is parsed as
         * a DNS hostname, never as an IP literal or an arbitrary URL path.
         */
        fun canonicalOrigin(input: String): String {
            val text = input.trim()
            require(text.isNotEmpty() && text.length <= 256) { "Enter an HTTPS Relay address" }
            val uri = URI(text)
            require(uri.scheme.equals("https", ignoreCase = true)) { "HTTPS is required" }
            require(uri.rawUserInfo == null && uri.rawQuery == null && uri.rawFragment == null) {
                "Relay URL cannot contain credentials, query, or fragment"
            }
            require(uri.rawPath.isNullOrEmpty() || uri.rawPath == "/") {
                "Use the Relay address without a path"
            }
            val host = uri.host?.lowercase(Locale.ROOT)
                ?: throw IllegalArgumentException("DNS hostname required")
            val labels = host.split('.')
            require(host.length in 1..253 &&
                labels.all { it.length in 1..63 &&
                    it.matches(Regex("[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")) } &&
                !host.matches(Regex("[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+"))
            ) { "A valid DNS hostname is required, not an IP address" }
            require(uri.port == -1 || uri.port in 1..65535) { "Invalid Relay port" }
            return "https://" + host + if (uri.port == -1) "" else ":" + uri.port
        }
    }
}
