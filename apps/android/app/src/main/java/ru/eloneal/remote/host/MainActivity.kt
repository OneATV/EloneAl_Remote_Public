package ru.eloneal.remote.host

import android.app.Activity
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.content.Intent
import android.media.projection.MediaProjectionManager
import android.media.projection.MediaProjectionConfig
import android.os.Build
import android.os.Bundle
import android.net.Uri
import android.provider.Settings
import android.os.SystemClock
import android.text.InputType
import android.text.Editable
import android.text.TextWatcher
import android.view.ViewGroup
import android.view.View
import android.widget.FrameLayout
import android.view.Gravity
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.util.concurrent.Executors

/** Receiving-only Android UI: saved Relay address + identity registration. */
class MainActivity : Activity() {
    companion object {
        private const val CAPTURE_REQUEST = 1001
    }

    private val relaySettings by lazy { RelaySettings(this) }
    private val registrationWorker = Executors.newSingleThreadExecutor()
    @Volatile private var inForeground = false

    /**
     * An already user-approved request may continue while the Activity is
     * covered by another app. The separate MediaProjection foreground
     * service visibly owns the capture consent and can revoke it at any
     * moment. No new request may be approved without visible UI.
     *
     * This alpha keeps an Activity-owned session alive only while the
     * existing Activity instance survives. Process/activity recreation
     * never silently restores a remote session.
     */
    private fun attendedSessionEligible(): Boolean =
        inForeground || (
            approvedRequest != null &&
            ProjectionService.isCapturing &&
            !isFinishing && !isDestroyed
        )
    private var verifiedOrigin: String? = null
    private var verifiedId: String? = null
    private var verifiedTrust: HostDeploymentTrust.Verified? = null
    private var tlsReady = false
    private var pendingRequest: HostPresence.PendingRequest? = null
    @Volatile private var relayAcceptedId: String? = null
    @Volatile private var approvedRequest: HostAuthoritySession.Request? = null
    private var sessionOwner: HostRemoteSession? = null
    private var controlApprovedForRequest = false
    private var filesApprovedForRequest = false
    private var pinLookupSerial = 0
    private var lastPinsRequestId: String? = null
    private var verifiedPins: HostAuthorityPeerPins.Pins? = null
    // A Join is one-use and consumes a durable server request claim.
    // Never retry it for the same request, including after reconnect.
    private var attemptedRequestId: String? = null
    private var wasCapturing = false
    // Explicit types break Kotlin's circular inference between the two callbacks.
    // The properties are initialized lazily, after their callback objects exist.
    private val preparedAuthority: HostAuthoritySession by lazy(LazyThreadSafetyMode.NONE) {
        HostAuthoritySession(applicationContext, object : HostAuthoritySession.Callbacks {
            override fun onStatus(status: String) {
                if (!isFinishing && !isDestroyed) sessionStatus.text = status
            }
            override fun onHostJoined(requestId: String) {
                val consent = approvedRequest
                if (consent?.requestId != requestId || !attendedSessionEligible() ||
                    !ProjectionService.isCapturing ||
                    pendingRequest?.requestId != requestId ||
                    !presence.acceptPending(requestId)) {
                    terminateApproved("Relay acceptance unavailable; request retired", false)
                } else {
                    sessionStatus.text = "Authority Host joined; requesting Relay acceptance..."
                }
            }
            override fun onPaired(requestId: String) {
                val consent = approvedRequest ?: return
                if (consent.requestId != requestId ||
                    relayAcceptedId != requestId || !attendedSessionEligible() ||
                    !ProjectionService.isCapturing ||
                    !preparedAuthority.pairedLive(requestId) ||
                    sessionOwner != null) return
                val owner = HostRemoteSession(
                    applicationContext,
                    consent,
                    authorizationLive = {
                        attendedSessionEligible() &&
                            relayAcceptedId == requestId &&
                            approvedRequest?.requestId == requestId &&
                            preparedAuthority.pairedLive(requestId) &&
                            relaySettings.savedOrigin() == consent.origin
                    },
                    controlAllowed = controlApprovedForRequest,
                    filesAllowed = filesApprovedForRequest,
                    callback = object : HostRemoteSession.Callback {
                        override fun onStatus(requestId: String, status: String) {
                            if (approvedRequest?.requestId == requestId)
                                e2eStatus.text = status
                        }
                        override fun onFailure(requestId: String, reason: String) {
                            if (approvedRequest?.requestId == requestId)
                                terminateApproved(reason, true)
                        }
                    },
                )
                sessionOwner = owner
                try {
                    owner.start()
                } catch (e: Exception) {
                    terminateApproved(
                        "Could not start Android E2E: ${e.message ?: "unavailable"}", true,
                    )
                }
            }
            override fun onRetired(requestId: String) {
                if (approvedRequest?.requestId == requestId) {
                    terminateApproved("Authority permission retired", true)
                }
            }
        })
    }
    private val presence: HostPresence by lazy(LazyThreadSafetyMode.NONE) {
        HostPresence(applicationContext, object : HostPresence.Callbacks {
            override fun onStatus(status: String) {
                // Relay signaling being online does not imply an active E2E
                // session. Show that distinction without a false amber state.
                presenceStatus.text = when (status) {
                    "Relay: online (signaling only)" ->
                        "Сервер: подключён (ожидание запросов)"
                    "Relay: accepted (Authority/E2E separately required)" ->
                        "Сервер: подключён (запрос принят)"
                    "Relay: connecting..." -> "Сервер: подключение…"
                    "Relay: offline (foreground-only host)" -> "Сервер: отключён"
                    "Relay: sending attended acceptance..." ->
                        "Сервер: отправка подтверждения…"
                    "Relay: ending active invitation..." ->
                        "Сервер: завершение сеанса…"
                    "Declining incoming request..." ->
                        "Сервер: отклонение запроса…"
                    else -> status
                }
            }
            override fun onPending(request: HostPresence.PendingRequest?) {
                val changed = request?.requestId != pendingRequest?.requestId
                val accepted = relayAcceptedId != null &&
                    relayAcceptedId == approvedRequest?.requestId
                pendingRequest = request
                incomingStatus.text = if (accepted) {
                    "Подключён оператор " + approvedRequest?.viewerId +
                        (if (controlApprovedForRequest) " (просмотр и управление E2E)"
                         else " (просмотр E2E)")
                } else if (request == null) "Входящие запросы: нет"
                else "Входящий запрос от " + request.requesterId +
                    " (требуется подтверждение на Android)"
                declineButton.isEnabled = request != null && !accepted
                if (changed && !(accepted && request == null)) {
                    if (approvedRequest != null) {
                        terminateApproved("Incoming request withdrawn or replaced", false)
                    } else {
                        preparedAuthority.retire()
                    }
                    pinLookupSerial += 1
                    lastPinsRequestId = null
                    verifiedPins = null
                    prepareButton.isEnabled = false
                    stopPreparationButton.isEnabled = false
                    pinsStatus.text = if (request == null)
                        "Проверка собеседника: нет запроса"
                    else "Проверка собеседника: ожидание сервера"
                }
                if (request != null && !accepted) {
                    // New invitations preselect available capabilities for
                    // convenience, but each still requires explicit approval.
                    // Do not override a user's choice during repeated polls.
                    if (changed) {
                        controlCheck.isChecked = HostAccessibilityService.isEnabled()
                        filesCheck.isChecked = HostAndroidFiles.isAvailable()
                    }
                    prepareButton.isEnabled = verifiedPins != null &&
                        ProjectionService.isCapturing &&
                        attemptedRequestId != request.requestId &&
                        request.expiresAtElapsedMs > SystemClock.elapsedRealtime()
                    resolvePeerPins(request)
                }
            }
            override fun onAccepted(requestId: String) {
                val consent = approvedRequest
                if (consent?.requestId != requestId ||
                    !attendedSessionEligible() || !ProjectionService.isCapturing) {
                    presence.endActive()
                    terminateApproved("Android consent withdrawn before Relay ACK", false)
                    return
                }
                try {
                    // Set local accepted state before the Authority
                    // callback: pairing can already be visible by the ACK.
                    relayAcceptedId = requestId
                    preparedAuthority.markRelayAccepted(requestId)
                    incomingStatus.text = "Подключён оператор Windows " +
                        consent.viewerId +
                        (if (controlApprovedForRequest) " (просмотр и управление)" else " (только просмотр)")
                    sessionStatus.text = "Relay accepted; waiting for paired Authority lease..."
                    stopPreparationButton.isEnabled = true
                } catch (e: Exception) {
                    presence.endActive()
                    terminateApproved("Authority Host join is no longer live", false)
                }
            }
            override fun onEnded(requestId: String, reason: String) {
                if (approvedRequest?.requestId == requestId ||
                    relayAcceptedId == requestId) {
                    terminateApproved("Remote session ended: $reason", false)
                }
            }
        })
    }
    private var registrationAttempt = 0
    private lateinit var relayInput: EditText
    private lateinit var registrationStatus: TextView
    private lateinit var authorityStatus: TextView
    private lateinit var tlsStatus: TextView
    private lateinit var presenceStatus: TextView
    private lateinit var incomingStatus: TextView
    private lateinit var pinsStatus: TextView
    private lateinit var sessionStatus: TextView
    private lateinit var e2eStatus: TextView
    private lateinit var controlCheck: CheckBox
    private lateinit var filesCheck: CheckBox
    private lateinit var sharedFolderStatus: TextView
    private lateinit var prepareButton: Button
    private lateinit var stopPreparationButton: Button
    private lateinit var declineButton: Button
    private lateinit var deviceIdStatus: TextView
    private lateinit var captureStatus: TextView
    private lateinit var accessibilityStatus: TextView
    private val captureListener: (Boolean) -> Unit = { active ->
        val lostProjection = wasCapturing && !active
        wasCapturing = active
        captureStatus.text = if (active)
            "Экран: трансляция включена"
        else "Экран: трансляция выключена"
        if (lostProjection) {
            // Android can revoke MediaProjection at any time. A screen-less
            // Host must immediately retire the current local Authority
            // preparation; no future Relay acceptance may be inferred.
            terminateApproved("Screen sharing revoked by Android", true)
        } else if (active) {
            val request = pendingRequest
            prepareButton.isEnabled = request != null &&
                verifiedPins != null && tlsReady && inForeground &&
                attemptedRequestId != request.requestId &&
                request.expiresAtElapsedMs > SystemClock.elapsedRealtime()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val density = resources.displayMetrics.density
        fun dp(value: Int): Int = (value * density).toInt()
        val bg = Color.rgb(15, 23, 42)
        val cardBg = Color.rgb(28, 40, 61)
        val inputBg = Color.rgb(20, 31, 49)
        val border = Color.rgb(51, 69, 96)
        val primary = Color.rgb(76, 148, 237)
        val white = Color.rgb(244, 247, 252)
        val secondary = Color.rgb(164, 182, 203)
        fun rounded(color: Int, radius: Int, outline: Int? = null): GradientDrawable =
            GradientDrawable().apply {
                setColor(color)
                cornerRadius = dp(radius).toFloat()
                if (outline != null) setStroke(dp(1), outline)
            }
        window.statusBarColor = bg
        window.navigationBarColor = bg
        // Three native pages in ONE Activity. Switching pages is just
        // visibility and never retires the authorized remote session.
        val root = FrameLayout(this)
        fun page(): Pair<ScrollView, LinearLayout> {
            val panel = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                setBackgroundColor(bg)
                setPadding(dp(16), dp(20), dp(16), dp(22))
            }
            val scroll = ScrollView(this@MainActivity).apply {
                isFillViewport = true
                setBackgroundColor(bg)
                addView(panel, ViewGroup.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ))
            }
            root.addView(scroll, FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ))
            return Pair(scroll, panel)
        }
        val (homeView, homePanel) = page()
        val (settingsView, settingsPanel) = page()
        val (diagnosticsView, diagnosticsPanel) = page()
        fun showPage(which: Int) {
            homeView.visibility = if (which == 0) View.VISIBLE else View.GONE
            settingsView.visibility = if (which == 1) View.VISIBLE else View.GONE
            diagnosticsView.visibility = if (which == 2) View.VISIBLE else View.GONE
        }
        showPage(0)
        var target = homePanel
        fun info(value: String, size: Float = 15f): TextView =
            TextView(this@MainActivity).apply {
                text = value
                textSize = size
                setTextColor(if (size >= 19f) white else secondary)
                setPadding(0, 0, 0, dp(7))
                target.addView(this)
            }
        fun section(parent: LinearLayout, title: String, subtitle: String = ""): LinearLayout {
            val card = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                background = rounded(cardBg, 16, border)
                setPadding(dp(16), dp(15), dp(16), dp(14))
            }
            parent.addView(card, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(13) })
            val oldTarget = target
            target = card
            info(title, 18f).apply {
                setTextColor(white)
                setTypeface(Typeface.DEFAULT, Typeface.BOLD)
            }
            if (subtitle.isNotBlank()) info(subtitle, 13f)
            target = oldTarget
            return card
        }
        fun styleButton(button: Button) {
            button.isAllCaps = false
            button.textSize = 14f
            button.minHeight = dp(48)
            button.setTextColor(white)
            button.backgroundTintList = ColorStateList(
                arrayOf(intArrayOf(android.R.attr.state_enabled), intArrayOf()),
                intArrayOf(Color.rgb(45, 98, 168), Color.rgb(54, 66, 83)),
            )
            button.setPadding(dp(8), dp(7), dp(8), dp(7))
        }
        fun action(label: String, listener: () -> Unit): Button {
            val button = Button(this@MainActivity).apply {
                text = label
                styleButton(this)
                setOnClickListener { listener() }
            }
            target.addView(button)
            return button
        }


        fun status(value: String): TextView {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.TOP
                setPadding(0, dp(2), 0, dp(7))
            }
            val icon = TextView(this).apply {
                textSize = 17f
                setPadding(0, 0, dp(9), 0)
            }
            row.addView(icon)
            val label = TextView(this).apply {
                textSize = 14f
                setTextColor(secondary)
            }
            row.addView(label, LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f,
            ))
            target.addView(row)
            label.addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
                override fun afterTextChanged(s: Editable?) {
                    val text = s.toString().lowercase()
                    val problem = listOf(
                        "ошиб", "недоступ", "отказ", "выключен", "не проверен",
                        "не получен", "нет соединения", "не активен",
                        "отключён", "прерван", "истёк",
                        "failed", "denied", "unavailable", "closed unexpectedly",
                    ).any { it in text }
                    val ready = !problem && listOf(
                        "актив", "включен", "разрешён", "разрешен",
                        "зарегистр", "проверен", "подтверж", "готов",
                        "подключён", "online", "ready",
                        "verified", "accepted", "paired", "issued",
                        "e2e ready", "encrypted jpeg tiles",
                    ).any { it in text }
                    val color = when {
                        problem -> Color.rgb(248, 113, 113)
                        ready -> Color.rgb(99, 211, 155)
                        else -> Color.rgb(250, 195, 106)
                    }
                    icon.text = when {
                        problem -> "×"
                        ready -> "✓"
                        else -> "•"
                    }
                    icon.setTextColor(color)
                }
            })
            label.text = value
            return label
        }


        // HOME: minimal ID, readiness and screen-sharing permission.
        target = homePanel
        info("EloneAl Remote", 27f).apply {
            setTypeface(Typeface.DEFAULT, Typeface.BOLD)
            setTextColor(white)
        }
        info("ANDROID · ПРИНИМАЮЩЕЕ УСТРОЙСТВО", 12f)
        target = section(homePanel, "Ваш ID", "Сообщи этот номер оператору")
        deviceIdStatus = info("", 29f).apply {
            setTextColor(white)
            setTypeface(Typeface.DEFAULT, Typeface.BOLD)
            setTextIsSelectable(true)
            letterSpacing = 0.045f
        }
        val homeReadyStatus = status("Подготовка устройства…")
        val homeHint = info("Для подключения понадобится разрешить доступ к экрану.", 13f)

        target = section(homePanel, "Доступ к экрану")
        val homeCaptureStatus = status("Экран: трансляция выключена")


        val homeCaptureButton = action("Разрешить доступ к экрану") {
            val manager = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
            // Android 14+ defaults to an individual-app picker. Capturing
            // only this app stops/hides the image when the user presses Home.
            // Request the whole display explicitly for remote support.
            val captureIntent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                manager.createScreenCaptureIntent(
                    MediaProjectionConfig.createConfigForDefaultDisplay(),
                )
            } else {
                manager.createScreenCaptureIntent()
            }
            startActivityForResult(captureIntent, CAPTURE_REQUEST)
        }


        // Request-specific grants stay explicit and default to unchecked.
        target = section(homePanel, "Входящий запрос",
            "Решение принимается только на этом устройстве")
        val pendingCard = target
        val homePendingId = info("", 22f).apply {
            setTextColor(white)
            setTypeface(Typeface.DEFAULT, Typeface.BOLD)
        }


        controlCheck = CheckBox(this).apply {
            text = "Разрешить управление Android в этом подключении"
            isChecked = HostAccessibilityService.isEnabled()
            setTextColor(white)
            buttonTintList = ColorStateList.valueOf(primary)
            textSize = 14f
            target.addView(this)
        }
        info("Управление включается отдельно для каждого сеанса.", 13f)

        filesCheck = CheckBox(this).apply {
            text = "Разрешить файловый менеджер для этого подключения"
            isChecked = HostAndroidFiles.isAvailable()
            isEnabled = HostAndroidFiles.isAvailable()
            setTextColor(white)
            buttonTintList = ColorStateList.valueOf(primary)
            textSize = 14f
            target.addView(this)
        }
        info("Доступны общие файлы и накопители. Защищённые данные других приложений недоступны.", 13f)

        prepareButton = Button(this).apply {
            text = "Разрешить подключение"
            styleButton(this)
            isEnabled = false
            setOnClickListener {
                val request = pendingRequest ?: return@setOnClickListener
                val pins = verifiedPins ?: return@setOnClickListener
                val origin = verifiedOrigin ?: return@setOnClickListener
                val hostId = verifiedId ?: return@setOnClickListener
                val trusted = verifiedTrust ?: return@setOnClickListener
                if (controlCheck.isChecked && !HostAccessibilityService.isEnabled()) {
                    sessionStatus.text =
                        "Разреши EloneAl Remote в настройках специальных возможностей Android"
                    return@setOnClickListener
                }
                if (!inForeground || !tlsReady || !ProjectionService.isCapturing ||
                    attemptedRequestId == request.requestId ||
                    relaySettings.savedOrigin() != origin ||
                    SystemClock.elapsedRealtime() >= request.expiresAtElapsedMs) {
                    sessionStatus.text =
                        "Разрешение недоступно: включи экран или запрос уже истёк"
                    isEnabled = false
                    return@setOnClickListener
                }
                try {
                    val approved = HostAuthoritySession.Request.checked(
                        origin, hostId, request.requesterId, request.requestId,
                        request.expiresAtElapsedMs, trusted, pins,
                    )
                    // Mark as used BEFORE any blocking one-use Authority Join.
                    attemptedRequestId = request.requestId
                    controlApprovedForRequest = controlCheck.isChecked
                    filesApprovedForRequest = filesCheck.isChecked &&
                        HostAndroidFiles.isAvailable()
                    approvedRequest = approved
                    relayAcceptedId = null
                    isEnabled = false
                    stopPreparationButton.isEnabled = true
                    e2eStatus.text = "E2E: ожидание подтверждения сервера"
                    preparedAuthority.approveAndPrepare(approved)
                } catch (e: Exception) {
                    sessionStatus.text = "Ошибка подтверждения подключения: " +
                        (e.message ?: "invalid request")
                }
            }
            target.addView(this)
        }

        declineButton = Button(this).apply {
            text = "Отклонить запрос"
            styleButton(this)
            isEnabled = false
            setOnClickListener {
                terminateApproved("Incoming request declined", true)
                stopPreparationButton.isEnabled = false
                prepareButton.isEnabled = false
                isEnabled = false
            }
            target.addView(this)
        }


        target = section(homePanel, "Текущий сеанс")
        val activeCard = target
        val homeActiveLabel = info("Подключение подтверждено", 18f)
        val homeActiveDetail = info("Защищённое соединение устанавливается…", 13f)


        stopPreparationButton = Button(this).apply {
            text = "Завершить сеанс"
            styleButton(this)
            isEnabled = false
            setOnClickListener {
                terminateApproved("Session stopped locally", true)
            }
            target.addView(this)
        }


        target = homePanel
        info("Управление и файлы разрешаются только при входящем запросе.", 13f)
        action("Настройки") { showPage(1) }
        action("Диагностика") { showPage(2) }

        // SETTINGS: server, Android permissions and screen capture controls.
        target = settingsPanel
        action("← На главный экран") { showPage(0) }
        info("Настройки", 25f).apply {
            setTextColor(white)
            setTypeface(Typeface.DEFAULT, Typeface.BOLD)
        }
        target = section(settingsPanel, "Сервер",
            "Адрес сохраняется на устройстве для следующих запусков")
        info("Адрес Relay", 14f)


        relayInput = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            setSingleLine(true)
            hint = "https://remote.example.com:43871"
            setText(relaySettings.savedOrigin().orEmpty())
            setTextColor(white)
            setHintTextColor(secondary)
            background = rounded(inputBg, 10, border)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            target.addView(this, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(9) })
        }

        action("Сохранить сервер и зарегистрировать ID") {
            terminateApproved("Changing Relay server", true)
            registrationAttempt += 1
            if (::authorityStatus.isInitialized)
                authorityStatus.text = "Центр доверия: не проверен для выбранного сервера"
            if (::tlsStatus.isInitialized)
                tlsStatus.text = "TLS: сертификат не получен для выбранного сервера"
            presence.stop()
            verifiedOrigin = null
            verifiedId = null
            verifiedTrust = null
            tlsReady = false
            pinLookupSerial += 1
            pendingRequest = null
            lastPinsRequestId = null
            verifiedPins = null
            prepareButton.isEnabled = false
            stopPreparationButton.isEnabled = false
            try {
                val origin = relaySettings.saveOrigin(relayInput.text.toString())
                renderCachedDeviceId()
                startRegistration(origin)
            } catch (e: Exception) {
                registrationStatus.text = "Не удалось сохранить адрес: ${e.message ?: "invalid URL"}"
            }
        }

        action("Проверить подключение к серверу") {
            terminateApproved("Reconnecting to Relay", true)
            presence.stop()
            verifiedPins = null
            pinLookupSerial += 1
            lastPinsRequestId = null
            prepareButton.isEnabled = false
            stopPreparationButton.isEnabled = false
            val origin = relaySettings.savedOrigin()
            if (origin == null) registrationStatus.text = "Сначала сохрани адрес сервера"
            else if (relayInput.text.toString().trim() != origin)
                registrationStatus.text = "Сначала сохрани изменённый адрес сервера"
            else startRegistration(origin)
        }


        target = section(settingsPanel, "Системные разрешения",
            "Настраиваются на самом устройстве Android")
        accessibilityStatus = status("Управление: служба специальных возможностей выключена")


        action("Настроить специальные возможности") {
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }


        sharedFolderStatus = status(HostAndroidFiles.status())


        action("Разрешить доступ ко всем файлам Android") {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val intent = Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION)
                    .setData(Uri.parse("package:$packageName"))
                try {
                    startActivity(intent)
                } catch (_: android.content.ActivityNotFoundException) {
                    startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
                }
            } else {
                sharedFolderStatus.text =
                    "Полный доступ к файлам требуется Android 11 или новее"
            }
        }


        target = section(settingsPanel, "Управление трансляцией")


        action("Остановить трансляцию экрана") {
            startService(Intent(this, ProjectionService::class.java).apply {
                action = ProjectionService.ACTION_STOP
            })
            captureStatus.text = "Экран: остановка трансляции…"
        }


        target = settingsPanel
        info("Экранная клавиатура Android работает через обычные касания. Передача клавиатуры и синхронизация буфера обмена не используются.", 13f)

        // DIAGNOSTICS: keep existing live status fields off the home screen.
        target = diagnosticsPanel
        action("← На главный экран") { showPage(0) }
        info("Диагностика", 25f).apply {
            setTextColor(white)
            setTypeface(Typeface.DEFAULT, Typeface.BOLD)
        }
        target = section(diagnosticsPanel, "Регистрация и сервер")
        registrationStatus = status("Регистрация: ожидание")
        authorityStatus = status("Центр доверия: не проверен")
        tlsStatus = status("TLS: сертификат не получен")
        presenceStatus = status("Сервер: нет соединения")
        target = section(diagnosticsPanel, "Подключение и E2E")
        incomingStatus = status("Входящие запросы: нет")
        pinsStatus = status("Проверка собеседника: нет запроса")
        sessionStatus = status("Подключение: ожидает разрешения")
        e2eStatus = status("E2E: сеанс не активен")
        captureStatus = status("Экран: трансляция выключена")

        // Presentation only; no permission is ever granted here.
        fun refreshHome() {
            val relayText = presenceStatus.text.toString().lowercase()
            val online = "подключён" in relayText ||
                "online" in relayText || "accepted" in relayText
            val registered = verifiedId != null && tlsReady
            val capturing = ProjectionService.isCapturing
            val current = approvedRequest
            homeReadyStatus.text = when {
                current != null -> "Подключение подтверждено"
                online && registered && capturing -> "Готов к подключению"
                online && registered -> "Сервер подключён"
                online -> "Проверка устройства…"
                else -> "Ожидание подключения к серверу"
            }
            homeHint.text = when {
                current != null -> "Подключение разрешено на этом устройстве."
                !capturing -> "Разреши доступ к экрану до запроса оператора."
                online && registered -> "Ожидаем входящий запрос от оператора."
                else -> "Проверяем соединение с сервером."
            }
            homeCaptureStatus.text = if (capturing)
                "Экран: трансляция включена"
            else "Экран: трансляция выключена"
            homeCaptureButton.visibility = if (capturing) View.GONE else View.VISIBLE
            val pending = pendingRequest
            pendingCard.visibility =
                if (pending != null && current == null) View.VISIBLE else View.GONE
            if (pending != null) {
                homePendingId.text = "Оператор: " +
                    pending.requesterId.chunked(3).joinToString(" ")
            }
            activeCard.visibility = if (current != null) View.VISIBLE else View.GONE
            if (current != null) {
                homeActiveLabel.text = "Оператор: " +
                    current.viewerId.chunked(3).joinToString(" ")
                homeActiveDetail.text = if (sessionOwner != null)
                    "Защищённый сеанс активен"
                else "Ожидаем установления защищённого соединения"
            }
        }
        val refreshWatcher = object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) { refreshHome() }
        }
        listOf(
            registrationStatus, authorityStatus, tlsStatus, presenceStatus,
            incomingStatus, pinsStatus, sessionStatus, e2eStatus,
            captureStatus, accessibilityStatus, sharedFolderStatus,
        ).forEach { it.addTextChangedListener(refreshWatcher) }

        setContentView(root)
        renderCachedDeviceId()
        refreshHome()
        relaySettings.savedOrigin()?.let { startRegistration(it) }
            ?: run { registrationStatus.text = "Укажи адрес сервера для регистрации" }
    }


    private fun renderCachedDeviceId() {
        // The home card already says "Ваш ID". Keep the number itself
        // short and readable on narrow phones / large Android fonts.
        deviceIdStatus.text = relaySettings.cachedDeviceId()?.let {
            it.chunked(3).joinToString(" ")
        } ?: "ID ещё не получен"
    }

    private fun startRegistration(origin: String) {
        registrationAttempt += 1
        val attempt = registrationAttempt
        terminateApproved("Registration restarted", true)
        verifiedPins = null
        prepareButton.isEnabled = false
        stopPreparationButton.isEnabled = false
        verifiedTrust = null
        tlsReady = false
        pinLookupSerial += 1
        lastPinsRequestId = null
        registrationStatus.text = "Регистрация на сервере…"
        authorityStatus.text = "Центр доверия: ожидание регистрации…"
        tlsStatus.text = "TLS: ожидание регистрации…"
        registrationWorker.execute {
            val response = try { Result.success(HostRegistration(applicationContext).register(origin)) }
                catch (e: Exception) { Result.failure(e) }
            val trust = if (response.isSuccess)
                try { Result.success(HostDeploymentTrust(applicationContext).verify(origin)) }
                catch (e: Exception) { Result.failure(e) }
            else null
            val trusted = trust?.getOrNull()
            val registered = response.getOrNull()
            val certificate = if (trusted != null && registered != null)
                try {
                    Result.success(HostTlsProvisioning(applicationContext).provision(
                        origin, registered.deviceId, trusted,
                    ))
                } catch (e: Exception) { Result.failure(e) }
            else null
            runOnUiThread {
                if (isFinishing || isDestroyed || attempt != registrationAttempt ||
                    relaySettings.savedOrigin() != origin) return@runOnUiThread
                response.fold(
                    onSuccess = { registered ->
                        try {
                            relaySettings.saveDeviceId(origin, registered.deviceId)
                            renderCachedDeviceId()
                            verifiedOrigin = origin
                            verifiedId = registered.deviceId
                            verifiedTrust = trusted
                            tlsReady = certificate?.isSuccess == true
                            pinLookupSerial += 1
                            pendingRequest = null
                            lastPinsRequestId = null
                            verifiedPins = null
                            pinsStatus.text = "Проверка собеседника: нет запроса"
                            if (inForeground) presence.start(origin, registered.deviceId)
                            authorityStatus.text = trust?.fold(
                                onSuccess = { "Центр доверия: подтверждён и закреплён" },
                                onFailure = { "Центр доверия недоступен: ${it.message ?: "verification failed"}" },
                            ) ?: "Центр доверия: не проверен"
                            tlsStatus.text = certificate?.fold(
                                onSuccess = { cert ->
                                    "TLS: " +
                                        if (cert.reused) "сохранённый сертификат проверен"
                                        else "сертификат выдан и подтверждён"
                                },
                                onFailure = { "TLS: сертификат недоступен: ${it.message ?: "provisioning failed"}" },
                            ) ?: "TLS: сертификат не получен"
                            registrationStatus.text = if (registered.created)
                                "Постоянный ID зарегистрирован"
                            else "Постоянный ID подтверждён"
                        } catch (e: Exception) {
                            registrationStatus.text = "Не удалось сохранить ID: ${e.message ?: "storage error"}"
                        }
                    },
                    onFailure = { error ->
                        registrationStatus.text = "Ошибка регистрации: ${error.message ?: "unknown error"}"
                        authorityStatus.text = "Центр доверия: не проверен"
                        tlsStatus.text = "TLS: сертификат не получен"
                    },
                )
            }
        }
    }

    /**
     * Read-only pin lookup is bound to the exact current invitation. A
     * request cancelled or replaced while HTTPS is running cannot update
     * the UI, let alone authorize an E2E stream.
     */
    private fun resolvePeerPins(request: HostPresence.PendingRequest) {
        if (lastPinsRequestId == request.requestId) return
        val origin = verifiedOrigin ?: return
        val id = verifiedId ?: return
        val trusted = verifiedTrust ?: return
        if (!tlsReady || !inForeground || relaySettings.savedOrigin() != origin) return
        lastPinsRequestId = request.requestId
        val serial = ++pinLookupSerial
        pinsStatus.text = "Проверка собеседника: сверка сертификатов…"
        registrationWorker.execute {
            val reply = try {
                Result.success(HostAuthorityPeerPins(applicationContext).fetch(
                    id, request.requesterId, request.requestId, trusted,
                ))
            } catch (e: Exception) { Result.failure(e) }
            runOnUiThread {
                if (isFinishing || isDestroyed || !inForeground ||
                    pinLookupSerial != serial || verifiedOrigin != origin ||
                    verifiedId != id || pendingRequest?.requestId != request.requestId ||
                    pendingRequest?.requesterId != request.requesterId ||
                    relaySettings.savedOrigin() != origin) return@runOnUiThread
                pinsStatus.text = reply.fold(
                    onSuccess = { verified ->
                        verifiedPins = verified
                        prepareButton.isEnabled = ProjectionService.isCapturing &&
                            attemptedRequestId != request.requestId &&
                            pendingRequest?.requestId == request.requestId &&
                            request.expiresAtElapsedMs > SystemClock.elapsedRealtime()
                        "Проверка собеседника: сертификаты подтверждены"
                    },
                    onFailure = {
                        verifiedPins = null
                        prepareButton.isEnabled = false
                        "Проверка собеседника: ${it.message ?: "Authority lookup denied"}"
                    },
                )
            }
        }
    }

    /**
     * Revokes local screen/input capability before any network teardown.
     * Relay ending is best-effort; losing the original authenticated
     * signaling connection also ends that accepted server-side pair.
     */
    private fun terminateApproved(reason: String, endRelay: Boolean) {
        val existing = approvedRequest
        approvedRequest = null
        relayAcceptedId = null
        sessionOwner?.stop()
        sessionOwner = null
        HostInputGrant.revoke()
        controlApprovedForRequest = false
        filesApprovedForRequest = false
        if (::controlCheck.isInitialized) controlCheck.isChecked = false
        if (::filesCheck.isInitialized) filesCheck.isChecked = false
        stopPreparationButton.isEnabled = false
        prepareButton.isEnabled = false
        HostCaptureBridge.revoke(existing?.requestId)
        HostSessionGate.revoke()
        if (endRelay && existing != null) {
            if (!presence.endActive()) presence.declinePending()
        }
        preparedAuthority.retire()
        if (existing != null) {
            // A successful certificate check belongs to THIS request only.
            // When the Relay has already sent pending=null, its onPending()
            // callback may not change again. Clear stale green status here.
            pinLookupSerial += 1
            lastPinsRequestId = null
            verifiedPins = null
            if (::pinsStatus.isInitialized) {
                pinsStatus.text =
                    if (pendingRequest != null &&
                        pendingRequest?.requestId != existing.requestId)
                        "Проверка собеседника: ожидание сервера"
                    else "Проверка собеседника: нет запроса"
            }
            if (::incomingStatus.isInitialized &&
                (pendingRequest == null ||
                    pendingRequest?.requestId == existing.requestId)) {
                incomingStatus.text = "Входящие запросы: нет"
            }
            // Do not mistake a normal local/Relay retirement for an E2E
            // failure. Conversely, retain meaningful diagnostics when the
            // required channel actually fails while the session is live.
            val normal = reason in setOf(
                "Session stopped locally",
                "Incoming request declined",
                "Changing Relay server",
                "Reconnecting to Relay",
                "Registration restarted",
                "Android Host destroyed",
                "Android Host left foreground",
                "Screen sharing revoked by Android",
            ) || reason == "Remote session ended: Relay session ended" ||
                reason == "Remote session ended: Relay session cancelled" ||
                reason == "Remote session ended: Relay session declined"
            val peerClosed = reason.startsWith("E2E ") &&
                (reason.contains("E2E TLS peer closed") ||
                    reason.contains("Connection reset without closing handshake"))
            if (::sessionStatus.isInitialized) {
                sessionStatus.text = when {
                    normal -> "Подключение: сеанс завершён"
                    peerClosed -> "Подключение: удалённая сторона закрыла канал"
                    else -> "Подключение: $reason"
                }
            }
            if (::e2eStatus.isInitialized) {
                e2eStatus.text = when {
                    normal -> "E2E: сеанс завершён"
                    peerClosed -> "E2E: соединение закрыто удалённой стороной"
                    else -> "E2E: ошибка — $reason"
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        inForeground = true
        ProjectionService.addCaptureListener(captureListener)
        val origin = verifiedOrigin
        val id = verifiedId
        // Returning from Home must not reset an accepted Relay connection.
        if (approvedRequest == null && origin != null && id != null &&
            relaySettings.savedOrigin() == origin) {
            presence.start(origin, id)
        }
    }

    override fun onStop() {
        inForeground = false
        val approvedCaptureStillActive =
            approvedRequest != null && ProjectionService.isCapturing &&
                !isFinishing && !isDestroyed
        if (!approvedCaptureStillActive) {
            // No unattended acceptance of new requests. Pending sessions
            // and invisible UI cannot independently authorize capture.
            terminateApproved("Android Host left foreground", true)
            prepareButton.isEnabled = false
            stopPreparationButton.isEnabled = false
            verifiedPins = null
            pinLookupSerial += 1
            pendingRequest = null
            lastPinsRequestId = null
            presence.stop()
            ProjectionService.removeCaptureListener(captureListener)
        }
        // Keep captureListener registered during an approved session so
        // Android MediaProjection.onStop revokes the E2E grant immediately
        // even while another application covers this Activity.
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        accessibilityStatus.text = if (HostAccessibilityService.isEnabled())
            "Управление: служба специальных возможностей включена"
        else "Управление: служба специальных возможностей выключена"
        sharedFolderStatus.text = HostAndroidFiles.status()
        filesCheck.isEnabled = HostAndroidFiles.isAvailable()
        if (!filesCheck.isEnabled) filesCheck.isChecked = false
    }

    override fun onDestroy() {
        // Closing the Activity (Back/Finish) must also end the ongoing
        // MediaProjection foreground service. Merely retiring Authority
        // would otherwise leave Android screen capture running locally.
        // On Home/minimize this method is NOT called, preserving the
        // already-approved background session.
        terminateApproved("Android Host destroyed", true)
        stopService(Intent(this, ProjectionService::class.java))
        ProjectionService.removeCaptureListener(captureListener)
        presence.stop()
        preparedAuthority.close()
        registrationWorker.shutdownNow()
        super.onDestroy()
    }

    @Deprecated("Activity result API is retained to keep this bootstrap dependency-free")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != CAPTURE_REQUEST || resultCode != RESULT_OK || data == null) return
        startForegroundService(Intent(this, ProjectionService::class.java).apply {
            action = ProjectionService.ACTION_START
            putExtra(ProjectionService.EXTRA_RESULT_CODE, resultCode)
            putExtra(ProjectionService.EXTRA_RESULT_DATA, data)
        })
        captureStatus.text = "Экран: запуск трансляции…"
    }
}
