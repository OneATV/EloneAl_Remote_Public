package ru.eloneal.remote.host

/**
 * No screen pixels leave Android without an active authenticated,
 * consented and Authority-paired E2E request. Only HostRemoteSession
 * opens this gate after the paired lease and both peer identities are
 * checked; the gate is immediately revoked on session withdrawal.
 * This gate does not grant Android Accessibility input control.
 */
internal object HostSessionGate {
    @Volatile
    private var requestId: String? = null

    fun authorize(id: String) {
        require(id.length == 64 && id.all { it in '0'..'9' || it in 'a'..'f' }) {
            "Invalid E2E request identifier"
        }
        requestId = id
    }

    fun revoke() {
        requestId = null
    }

    fun permits(id: String): Boolean =
        requestId == id && ProjectionService.isCapturing
}
