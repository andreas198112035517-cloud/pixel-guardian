package se.guardian.pixel.ui

import android.app.Application
import android.content.Intent
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import se.guardian.pixel.ai.AiScamAndBotnetShield
import se.guardian.pixel.ai.PreBankAuditResult
import se.guardian.pixel.ai.TextThreatAnalysis
import se.guardian.pixel.bluetooth.BluetoothAuditState
import se.guardian.pixel.bluetooth.BluetoothBleSentinel
import se.guardian.pixel.hardware.GuardianSweepWorker
import se.guardian.pixel.hardware.PixelHardwareSnapshot
import se.guardian.pixel.hardware.PixelHardwareSymbiosis
import se.guardian.pixel.honeypot.HoneypotState
import se.guardian.pixel.honeypot.UserSpaceDecoyWatcher
import se.guardian.pixel.integrity.BaselineAuditReport
import se.guardian.pixel.integrity.TitanKeystoreSealer
import se.guardian.pixel.integrity.UserSpaceInventory
import se.guardian.pixel.maintenance.CacheCleanReport
import se.guardian.pixel.maintenance.CacheHygieneEngine
import se.guardian.pixel.nas.NasBridgeConfig
import se.guardian.pixel.nas.NasBridgeResult
import se.guardian.pixel.nas.NasConfigStore
import se.guardian.pixel.nas.NasGuardianBridgeClient
import se.guardian.pixel.nas.NasStatusSnapshot
import se.guardian.pixel.nas.PcBridgeConfig
import se.guardian.pixel.nas.PcSystemGuardianSnapshot
import se.guardian.pixel.prefs.ProtectionPrefsStore
import se.guardian.pixel.prefs.ProtectionSettings
import se.guardian.pixel.radio.RadioBasebandPosture
import se.guardian.pixel.radio.RadioBasebandSentinel
import se.guardian.pixel.shield.BloomThreatEngine
import se.guardian.pixel.shield.GuardianVpnService
import se.guardian.pixel.shield.ShieldAllowlistStore
import se.guardian.pixel.shield.ShieldTelemetry
import se.guardian.pixel.shield.ShieldTelemetryState
import se.guardian.pixel.wifi.PinnedWifiProfile
import se.guardian.pixel.wifi.PinnedWifiStore
import se.guardian.pixel.wifi.WifiMitmSentinel
import se.guardian.pixel.wifi.WifiPostureReport

data class GuardianUiState(
    val selectedTab: Int = 0,
    val protectionSettings: ProtectionSettings = ProtectionSettings(),
    val textTestInput: String = "b4nkid-login.xyz",
    val textAnalysis: TextThreatAnalysis? = null,
    val preBankAudit: PreBankAuditResult? = null,
    val allowlistInput: String = "",
    val wifiReport: WifiPostureReport? = null,
    val pinnedWifiProfiles: Map<String, PinnedWifiProfile> = emptyMap(),
    val hasWifiBssidPermission: Boolean = false,
    val radioPosture: RadioBasebandPosture? = null,
    val inventoryLoading: Boolean = true,
    val inventoryReport: BaselineAuditReport? = null,
    val hardwareSnapshot: PixelHardwareSnapshot? = null,
    val lastCacheCleanReport: CacheCleanReport? = null,
    val pcConfig: PcBridgeConfig = PcBridgeConfig(),
    val pcBusy: Boolean = false,
    val pcStatus: PcSystemGuardianSnapshot? = null,
    val pcMessage: String? = null,
    val pcHmacVerified: Boolean = false,
    val nasConfig: NasBridgeConfig = NasBridgeConfig(),
    val nasBusy: Boolean = false,
    val nasStatus: NasStatusSnapshot? = null,
    val nasMessage: String? = null,
    val nasHmacVerified: Boolean = false,
)

class GuardianViewModel(application: Application) : AndroidViewModel(application) {

    private val sealer = TitanKeystoreSealer()
    private val decoyWatcher = UserSpaceDecoyWatcher(application)
    private var bloomBytes: ByteArray? = null

    private val _uiState = MutableStateFlow(GuardianUiState())
    val uiState: StateFlow<GuardianUiState> = _uiState.asStateFlow()

    val shieldTelemetry: StateFlow<ShieldTelemetryState> = ShieldTelemetry.state
    val honeypotState: StateFlow<HoneypotState> = decoyWatcher.state
    val bluetoothState: StateFlow<BluetoothAuditState> = BluetoothBleSentinel.state

    init {
        GuardianSweepWorker.schedulePeriodic(application)
        BluetoothBleSentinel.registerReceiver(application)

        viewModelScope.launch(Dispatchers.IO) {
            val prefs = ProtectionPrefsStore.load(application)
            val bytes = BloomThreatEngine.loadFromAssets(application)
            bloomBytes = bytes
            ShieldTelemetry.setBloomHeader(BloomThreatEngine.parseBloomHeader(bytes))
            val allowlist = ShieldAllowlistStore.load(application)
            ShieldTelemetry.setCustomAllowlist(allowlist)

            val initialTextAnalysis = AiScamAndBotnetShield.analyzeTextAndLinks(
                rawText = _uiState.value.textTestInput,
                bloomBytes = bytes,
                customAllowlist = allowlist,
            )

            decoyWatcher.startWatching()
            val inv = UserSpaceInventory.auditAgainstBaseline(application, sealer)
            val hw = PixelHardwareSymbiosis.snapshot(application)
            val wifi = WifiMitmSentinel.inspectCurrentWifi(application)
            val pinned = PinnedWifiStore.loadAll(application)
            val hasBssidPerm = WifiMitmSentinel.hasFineLocationPermission(application)
            val ble = BluetoothBleSentinel.refreshAudit(application)
            val radio = RadioBasebandSentinel.inspect(application)
            val preBank = AiScamAndBotnetShield.runPreBankCheck(
                context = application,
                wifi = wifi,
                shield = ShieldTelemetry.state.value,
                unapprovedBleCount = ble.unapprovedConnectedCount,
                inventory = inv,
            )
            val nasCfg = NasConfigStore.load(application, sealer)
            val pcCfg = NasConfigStore.loadPcConfig(application, sealer)

            _uiState.update {
                it.copy(
                    protectionSettings = prefs,
                    textAnalysis = initialTextAnalysis,
                    preBankAudit = preBank,
                    wifiReport = wifi,
                    pinnedWifiProfiles = pinned,
                    hasWifiBssidPermission = hasBssidPerm,
                    radioPosture = radio,
                    inventoryLoading = false,
                    inventoryReport = inv,
                    hardwareSnapshot = hw,
                    nasConfig = nasCfg,
                    pcConfig = pcCfg,
                )
            }
            importUsbPairingInternal(openRemoteOnImport = false)
        }
    }

    fun importUsbPairingIfPresent(openRemoteOnImport: Boolean = true) {
        viewModelScope.launch(Dispatchers.IO) {
            importUsbPairingInternal(openRemoteOnImport = openRemoteOnImport)
        }
    }

    private fun importUsbPairingInternal(openRemoteOnImport: Boolean) {
        val app = getApplication<Application>()
        val extDir = app.getExternalFilesDir(null) ?: return
        val pairingFile = java.io.File(extDir, "usb_pairing.json")
        if (!pairingFile.isFile) return

        val rawText = runCatching { pairingFile.readText(Charsets.UTF_8) }.getOrNull()
        runCatching {
            val len = pairingFile.length().toInt().coerceIn(0, 65536)
            if (len > 0) pairingFile.writeBytes(ByteArray(len))
            pairingFile.delete()
        }
        if (rawText.isNullOrBlank()) return

        val obj = runCatching { org.json.JSONObject(rawText) }.getOrNull() ?: return
        val pcKey = obj.optString("pcSharedKey", "").trim()
        val pcPin = obj.optString("pcCertPinSha256", "").trim()
        if (pcKey.isNotEmpty()) {
            NasConfigStore.savePcConfig(
                context = app,
                sealer = sealer,
                enabled = true,
                host = obj.optString("pcHost", "127.0.0.1").ifBlank { "127.0.0.1" },
                port = obj.optInt("pcPort", 9449),
                useTls13 = obj.optBoolean("pcTls13", true),
                certPinSha256 = pcPin,
                plainSharedKey = pcKey,
            )
        }

        val nasKey = obj.optString("nasSharedKey", "").trim()
        if (nasKey.isNotEmpty()) {
            NasConfigStore.save(
                context = app,
                sealer = sealer,
                enabled = true,
                host = obj.optString("nasHost", "127.0.0.1").ifBlank { "127.0.0.1" },
                port = obj.optInt("nasPort", 9448),
                plainSharedKey = nasKey,
            )
        }

        val reloadedPc = NasConfigStore.loadPcConfig(app, sealer)
        val reloadedNas = NasConfigStore.load(app, sealer)
        val openRemote = openRemoteOnImport || obj.optBoolean("openRemoteTab", false)
        _uiState.update {
            it.copy(
                pcConfig = reloadedPc,
                nasConfig = reloadedNas,
                selectedTab = if (openRemote) 3 else it.selectedTab,
                pcMessage = "USB-parning krypterad i Titan M3 StrongBox. Hämtar PC-status...",
                nasMessage = "USB-parning krypterad i Titan M3 StrongBox. Hämtar NAS-status...",
            )
        }
        if (reloadedPc.enabled) fetchPcGuardianStatus()
        if (reloadedNas.enabled) fetchNasStatus()
    }

    fun selectTab(index: Int) {
        _uiState.update { it.copy(selectedTab = index) }
    }

    fun updateProtectionSetting(transform: (ProtectionSettings) -> ProtectionSettings) {
        val app = getApplication<Application>()
        val next = ProtectionPrefsStore.update(app, transform)
        _uiState.update { it.copy(protectionSettings = next) }
        if (shieldTelemetry.value.vpnActive) {
            app.startService(
                Intent(app, GuardianVpnService::class.java).setAction(GuardianVpnService.ACTION_REFRESH_POLICY),
            )
        }
    }

    fun updateTextTestInput(value: String) {
        _uiState.update { it.copy(textTestInput = value) }
    }

    fun analyzeTextOrUrl(overrideText: String? = null) {
        val target = (overrideText ?: _uiState.value.textTestInput).trim()
        val allowlist = shieldTelemetry.value.customAllowlist
        val analysis = AiScamAndBotnetShield.analyzeTextAndLinks(
            rawText = target,
            bloomBytes = bloomBytes,
            customAllowlist = allowlist,
        )
        _uiState.update {
            it.copy(
                textTestInput = target,
                textAnalysis = analysis,
            )
        }
    }

    fun inspectSharedText(sharedText: String) {
        _uiState.update { it.copy(selectedTab = 0) }
        analyzeTextOrUrl(sharedText)
    }

    fun runPreBankCheck() {
        val app = getApplication<Application>()
        viewModelScope.launch(Dispatchers.IO) {
            val wifi = WifiMitmSentinel.inspectCurrentWifi(app)
            val ble = BluetoothBleSentinel.refreshAudit(app)
            val inv = _uiState.value.inventoryReport ?: UserSpaceInventory.auditAgainstBaseline(app, sealer)
            val radio = RadioBasebandSentinel.inspect(app)
            val preBank = AiScamAndBotnetShield.runPreBankCheck(
                context = app,
                wifi = wifi,
                shield = ShieldTelemetry.state.value,
                unapprovedBleCount = ble.unapprovedConnectedCount,
                inventory = inv,
            )
            _uiState.update {
                it.copy(
                    wifiReport = wifi,
                    radioPosture = radio,
                    inventoryReport = inv,
                    preBankAudit = preBank,
                )
            }
        }
    }

    fun refreshWifiPosture() {
        val app = getApplication<Application>()
        viewModelScope.launch(Dispatchers.IO) {
            val wifi = WifiMitmSentinel.inspectCurrentWifi(app)
            val pinned = PinnedWifiStore.loadAll(app)
            val hasBssidPerm = WifiMitmSentinel.hasFineLocationPermission(app)
            _uiState.update {
                it.copy(
                    wifiReport = wifi,
                    pinnedWifiProfiles = pinned,
                    hasWifiBssidPermission = hasBssidPerm,
                )
            }
        }
    }

    fun pinCurrentWifi() {
        val app = getApplication<Application>()
        val cur = _uiState.value.wifiReport ?: return
        if (!cur.wifiConnected || !cur.bssidVisible) return
        val updated = PinnedWifiStore.pinNetwork(
            context = app,
            ssid = cur.ssid,
            bssid = cur.bssid,
            gatewayIp = cur.gatewayIp,
            securityType = cur.securityType,
        )
        _uiState.update { it.copy(pinnedWifiProfiles = updated) }
        refreshWifiPosture()
    }

    fun removePinnedWifi(ssid: String) {
        val updated = PinnedWifiStore.removeNetwork(getApplication(), ssid)
        _uiState.update { it.copy(pinnedWifiProfiles = updated) }
        refreshWifiPosture()
    }

    fun refreshBluetooth() {
        BluetoothBleSentinel.refreshAudit(getApplication())
    }

    fun setBluetoothDeviceApproved(mac: String, alias: String, approved: Boolean) {
        BluetoothBleSentinel.setDeviceApproved(getApplication(), mac, alias, approved)
        runPreBankCheck()
    }

    fun refreshRadioPosture() {
        val app = getApplication<Application>()
        viewModelScope.launch(Dispatchers.IO) {
            val radio = RadioBasebandSentinel.inspect(app)
            _uiState.update { it.copy(radioPosture = radio) }
        }
    }

    fun cleanCachesAndClipboard(scrubClipboard: Boolean = true) {
        val app = getApplication<Application>()
        viewModelScope.launch(Dispatchers.IO) {
            val report = CacheHygieneEngine.cleanCachesAndClipboard(app, scrubClipboard)
            _uiState.update { it.copy(lastCacheCleanReport = report) }
        }
    }

    fun launchHiddenSystemCachePurge() {
        CacheHygieneEngine.launchSystemHiddenCachePurge(getApplication())
    }

    fun updateAllowlistInput(value: String) {
        _uiState.update { it.copy(allowlistInput = value) }
    }

    fun addAllowlistDomain() {
        val input = _uiState.value.allowlistInput.trim()
        if (input.isEmpty()) return
        ShieldAllowlistStore.addDomain(getApplication(), input)
        _uiState.update { it.copy(allowlistInput = "") }
        analyzeTextOrUrl()
    }

    fun removeAllowlistDomain(domain: String) {
        ShieldAllowlistStore.removeDomain(getApplication(), domain)
        analyzeTextOrUrl()
    }

    fun startVpnShield() {
        val app = getApplication<Application>()
        val intent = Intent(app, GuardianVpnService::class.java).setAction(GuardianVpnService.ACTION_START)
        app.startForegroundService(intent)
    }

    fun stopVpnShield() {
        val app = getApplication<Application>()
        val intent = Intent(app, GuardianVpnService::class.java).setAction(GuardianVpnService.ACTION_STOP)
        app.startService(intent)
    }

    fun refreshInventory() {
        _uiState.update { it.copy(inventoryLoading = true) }
        viewModelScope.launch(Dispatchers.IO) {
            val inv = UserSpaceInventory.auditAgainstBaseline(getApplication(), sealer)
            val radio = RadioBasebandSentinel.inspect(getApplication())
            _uiState.update {
                it.copy(
                    inventoryLoading = false,
                    inventoryReport = inv,
                    radioPosture = radio,
                )
            }
        }
    }

    fun sealBaselineInTitan() {
        _uiState.update { it.copy(inventoryLoading = true) }
        viewModelScope.launch(Dispatchers.IO) {
            val inv = UserSpaceInventory.sealBaseline(getApplication(), sealer)
            _uiState.update { it.copy(inventoryLoading = false, inventoryReport = inv) }
        }
    }

    fun triggerHoneypotSelfTest() {
        viewModelScope.launch(Dispatchers.IO) {
            decoyWatcher.triggerSelfTest()
        }
    }

    fun acknowledgeHoneypotAlerts() {
        viewModelScope.launch(Dispatchers.IO) {
            decoyWatcher.acknowledgeAll()
        }
    }

    fun refreshHardware() {
        viewModelScope.launch(Dispatchers.IO) {
            val hw = PixelHardwareSymbiosis.snapshot(getApplication())
            _uiState.update { it.copy(hardwareSnapshot = hw) }
        }
    }

    fun savePcBridgeConfig(
        enabled: Boolean,
        host: String,
        portText: String,
        useTls13: Boolean,
        certPinSha256: String,
        sharedKey: String,
    ) {
        val port = portText.toIntOrNull()?.coerceIn(1, 65535) ?: 9449
        viewModelScope.launch(Dispatchers.IO) {
            NasConfigStore.savePcConfig(
                context = getApplication(),
                sealer = sealer,
                enabled = enabled,
                host = host,
                port = port,
                useTls13 = useTls13,
                certPinSha256 = certPinSha256,
                plainSharedKey = sharedKey,
            )
            val reloaded = NasConfigStore.loadPcConfig(getApplication(), sealer)
            _uiState.update {
                it.copy(
                    pcConfig = reloaded,
                    pcMessage = "PC System Guardian-bryggan sparad (nyckel krypterad i Android Keystore).",
                )
            }
        }
    }

    fun fetchPcGuardianStatus() {
        val cfg = _uiState.value.pcConfig
        if (!cfg.enabled) {
            _uiState.update { it.copy(pcMessage = "Aktivera PC System Guardian-bryggan först.") }
            return
        }
        _uiState.update { it.copy(pcBusy = true, pcMessage = null) }
        viewModelScope.launch {
            when (
                val res = NasGuardianBridgeClient.fetchPcGuardianStatus(
                    host = cfg.host,
                    port = cfg.port,
                    rawKey = cfg.sharedKeyPlainOrSealed,
                    useTls13 = cfg.useTls13,
                    certPinSha256 = cfg.certPinSha256,
                )
            ) {
                is NasBridgeResult.Success -> {
                    _uiState.update {
                        it.copy(
                            pcBusy = false,
                            pcStatus = res.data,
                            pcHmacVerified = res.verifiedResponseHmac,
                            pcMessage = "TLS 1.3 + Cert-Pin + HMAC verifierad mot ${res.data.service}",
                        )
                    }
                }
                is NasBridgeResult.Error -> {
                    _uiState.update {
                        it.copy(
                            pcBusy = false,
                            pcHmacVerified = false,
                            pcMessage = res.message,
                        )
                    }
                }
            }
        }
    }

    fun saveNasConfig(enabled: Boolean, host: String, portText: String, sharedKey: String) {
        val port = portText.toIntOrNull()?.coerceIn(1, 65535) ?: 9448
        viewModelScope.launch(Dispatchers.IO) {
            NasConfigStore.save(getApplication(), sealer, enabled, host, port, sharedKey)
            val reloaded = NasConfigStore.load(getApplication(), sealer)
            _uiState.update {
                it.copy(
                    nasConfig = reloaded,
                    nasMessage = "NAS-konfiguration sparad lokalt (nyckel krypterad i Android Keystore).",
                )
            }
        }
    }

    fun fetchNasStatus() {
        val cfg = _uiState.value.nasConfig
        if (!cfg.enabled) {
            _uiState.update { it.copy(nasMessage = "Aktivera NAS-bryggan först.") }
            return
        }
        _uiState.update { it.copy(nasBusy = true, nasMessage = null) }
        viewModelScope.launch {
            when (val res = NasGuardianBridgeClient.fetchStatus(cfg.host, cfg.port, cfg.sharedKeyPlainOrSealed)) {
                is NasBridgeResult.Success -> {
                    _uiState.update {
                        it.copy(
                            nasBusy = false,
                            nasStatus = res.data,
                            nasHmacVerified = res.verifiedResponseHmac,
                            nasMessage = "HMAC-SHA256 verifierad mot ${res.data.service} v${res.data.version}",
                        )
                    }
                }
                is NasBridgeResult.Error -> {
                    _uiState.update {
                        it.copy(
                            nasBusy = false,
                            nasHmacVerified = false,
                            nasMessage = res.message,
                        )
                    }
                }
            }
        }
    }

    fun triggerNasDeltaScan() {
        val cfg = _uiState.value.nasConfig
        if (!cfg.enabled) {
            _uiState.update { it.copy(nasMessage = "Aktivera NAS-bryggan först.") }
            return
        }
        _uiState.update { it.copy(nasBusy = true, nasMessage = null) }
        viewModelScope.launch {
            when (val res = NasGuardianBridgeClient.triggerDeltaScan(cfg.host, cfg.port, cfg.sharedKeyPlainOrSealed)) {
                is NasBridgeResult.Success -> {
                    _uiState.update {
                        it.copy(
                            nasBusy = false,
                            nasStatus = res.data,
                            nasHmacVerified = res.verifiedResponseHmac,
                            nasMessage = "Deltaskanning slutförd (${res.data.lastScanMode}).",
                        )
                    }
                }
                is NasBridgeResult.Error -> {
                    _uiState.update {
                        it.copy(
                            nasBusy = false,
                            nasMessage = res.message,
                        )
                    }
                }
            }
        }
    }

    override fun onCleared() {
        BluetoothBleSentinel.unregisterReceiver(getApplication())
        decoyWatcher.stopWatching()
        super.onCleared()
    }
}
