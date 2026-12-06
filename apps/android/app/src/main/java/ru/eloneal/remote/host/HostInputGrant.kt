package ru.eloneal.remote.host

/**
 * Per-request authorization for remote Android input. MediaProjection and
 * the Android Accessibility setting alone never authorize operator control.
 *
 * The on-device user must separately enable control for a specific
 * attended E2E session. Revoked on disconnect, projection stop or when
 * Android disables/interrupts Accessibility. Never persisted.
 */
internal object HostInputGrant {
    @Volatile private var allowedRequestId: String? = null

    fun authorize(requestId: String) {
        require(requestId.matches(Regex("[0-9a-f]{64}")) &&
            HostSessionGate.permits(requestId) &&
            HostAccessibilityService.isEnabled()) {
            "Remote control requires current consent and enabled Accessibility"
        }
        allowedRequestId = requestId
    }

    fun revoke() {
        allowedRequestId = null
        HostAccessibilityService.abortActiveGesture()
    }

    fun permits(requestId: String): Boolean =
        allowedRequestId == requestId &&
            HostSessionGate.permits(requestId) &&
            HostAccessibilityService.isEnabled()
}
