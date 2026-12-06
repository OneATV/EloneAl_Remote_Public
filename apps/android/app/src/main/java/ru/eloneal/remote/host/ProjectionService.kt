package ru.eloneal.remote.host

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.ImageReader
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Looper
import android.util.DisplayMetrics
import android.view.WindowManager

/**
 * MediaProjection has to be explicitly granted by Android for every capture
 * session. No background component may start it silently.
 * ImageReader pixels remain local until a currently authorized
 * HostRemoteSession consumer is explicitly bound to the E2E bridge.
 */
class ProjectionService : Service() {
    companion object {
        const val ACTION_START = "ru.eloneal.remote.host.START_CAPTURE"
        const val ACTION_STOP = "ru.eloneal.remote.host.STOP_CAPTURE"
        const val EXTRA_RESULT_CODE = "resultCode"
        const val EXTRA_RESULT_DATA = "resultData"

        private const val CHANNEL_ID = "eloneal_capture"
        private const val NOTIFICATION_ID = 101

        @Volatile
        var isCapturing: Boolean = false
            private set

        // E2E monitor geometry is the user-approved, already-scaled
        // projection surface, not a second capture of the physical display.
        @Volatile var captureWidth: Int = 0
            private set
        @Volatile var captureHeight: Int = 0
            private set
        @Volatile var physicalDisplayWidth: Int = 0
            private set
        @Volatile var physicalDisplayHeight: Int = 0
            private set

        // MainActivity and this foreground service share a process and main
        // thread. Notify only while the UI is visible; no polling or exported
        // broadcast is needed.
        private val captureListeners = mutableSetOf<(Boolean) -> Unit>()

        fun addCaptureListener(listener: (Boolean) -> Unit) {
            captureListeners.add(listener)
            listener(isCapturing)
        }

        fun removeCaptureListener(listener: (Boolean) -> Unit) {
            captureListeners.remove(listener)
        }

        private fun updateCaptureState(active: Boolean) {
            if (isCapturing == active) return
            isCapturing = active
            captureListeners.toList().forEach { it(active) }
        }
    }

    private var projection: MediaProjection? = null
    private var display: VirtualDisplay? = null
    private var reader: ImageReader? = null
    private var captureThread: HandlerThread? = null
    private var stopping = false
    private val main = Handler(Looper.getMainLooper())

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                getString(R.string.capture_channel),
                NotificationManager.IMPORTANCE_LOW,
            ),
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                closeCapture()
                stopSelf()
            }
            ACTION_START -> {
                if (projection != null || isCapturing) return START_NOT_STICKY
                val resultCode = intent.getIntExtra(EXTRA_RESULT_CODE, Int.MIN_VALUE)
                @Suppress("DEPRECATION")
                val data = intent.getParcelableExtra<Intent>(EXTRA_RESULT_DATA)
                if (resultCode != android.app.Activity.RESULT_OK || data == null) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                // Android 14+: a mediaProjection foreground service may only
                // start after the user's OS consent activity has completed.
                try {
                    startForeground(
                        NOTIFICATION_ID,
                        notification(),
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION,
                    )
                    startCapture(resultCode, data)
                } catch (_: RuntimeException) {
                    closeCapture()
                    stopSelf()
                }
            }
            else -> stopSelf()
        }
        return START_NOT_STICKY
    }

    private fun notification(): Notification {
        val stop = Intent(this, ProjectionService::class.java).apply { action = ACTION_STOP }
        val pendingStop = PendingIntent.getService(
            this, 1, stop, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_eloneal_monochrome)
            .setContentTitle(getString(R.string.capture_notification))
            .setContentText(getString(R.string.capture_notification_body))
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(
                    android.R.drawable.ic_menu_close_clear_cancel,
                    getString(R.string.stop),
                    pendingStop,
                ).build(),
            )
            .build()
    }

    private fun startCapture(resultCode: Int, data: Intent) {
        val manager = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
        val mediaProjection = manager.getMediaProjection(resultCode, data)
            ?: throw IllegalStateException("Android did not provide a MediaProjection")
        projection = mediaProjection
        mediaProjection.registerCallback(object : MediaProjection.Callback() {
            override fun onStop() {
                main.post {
                    closeCapture()
                    stopSelf()
                }
            }
        }, main)

        @Suppress("DEPRECATION")
        val metrics = DisplayMetrics().also {
            (getSystemService(Context.WINDOW_SERVICE) as WindowManager)
                .defaultDisplay.getRealMetrics(it)
        }
        val physicalWidth = metrics.widthPixels
        val physicalHeight = metrics.heightPixels
        require(physicalWidth in 2..8192 && physicalHeight in 2..8192) {
            "Unsupported Android display dimensions"
        }
        // Encode-time JPEG on a CPU-bound Android emulator is expensive.
        // During the view-only MVP use a bounded, aspect-preserving capture
        // size: 720x1600 portrait or 1280x720 landscape. The viewer already
        // supports the same ERS4 protocol; no cropping or server-side
        // scaling is involved. Keep the surface dimensions even.
        val portrait = physicalHeight > physicalWidth
        val maxWidth = if (portrait) 720.0 else 1280.0
        val maxHeight = if (portrait) 1600.0 else 720.0
        val factor = minOf(
            1.0,
            maxWidth / physicalWidth.toDouble(),
            maxHeight / physicalHeight.toDouble(),
        )
        val width = (((physicalWidth * factor).toInt() / 2) * 2).coerceAtLeast(2)
        val height = (((physicalHeight * factor).toInt() / 2) * 2).coerceAtLeast(2)

        captureThread = HandlerThread("EloneAlCapture").also { it.start() }
        val handler = Handler(captureThread!!.looper)
        val imageReader = ImageReader.newInstance(width, height, PixelFormat.RGBA_8888, 2)
        reader = imageReader
        imageReader.setOnImageAvailableListener({ source ->
            // Capture frames are dropped locally unless a verified
            // E2E session owner explicitly binds HostCaptureBridge.
            // Never forward raw ImageReader pixel data to a WebSocket.
            val frame = source.acquireLatestImage()
            if (frame != null) {
                try {
                    HostCaptureBridge.consume(frame)
                } finally {
                    frame.close()
                }
            }
        }, handler)

        display = mediaProjection.createVirtualDisplay(
            "EloneAl Remote Host",
            width, height, metrics.densityDpi,
            DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
            imageReader.surface, null, handler,
        )
        physicalDisplayWidth = physicalWidth
        physicalDisplayHeight = physicalHeight
        captureWidth = width
        captureHeight = height
        updateCaptureState(true)
    }

    private fun closeCapture() {
        if (stopping) return
        stopping = true
        updateCaptureState(false)
        captureWidth = 0
        captureHeight = 0
        physicalDisplayWidth = 0
        physicalDisplayHeight = 0
        HostInputGrant.revoke()
        HostCaptureBridge.revoke()
        HostSessionGate.revoke()
        display?.release()
        display = null
        reader?.close()
        reader = null
        projection?.stop()
        projection = null
        captureThread?.quitSafely()
        captureThread = null
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // Backstop for task removal on Android implementations that
        // deliver this callback. The manifest's stopWithTask flag is the
        // primary guarantee for swipe-away from Recents.
        closeCapture()
        stopSelf()
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        closeCapture()
        super.onDestroy()
    }
}
