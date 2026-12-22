package se.guardian.pixel.ui

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import android.view.Choreographer
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import se.guardian.pixel.bluetooth.BluetoothAuditState
import se.guardian.pixel.catalog.FeatureCatalog
import se.guardian.pixel.prefs.ProtectionSettings
import se.guardian.pixel.radio.RadioBasebandSentinel
import se.guardian.pixel.shield.BloomThreatEngine
import se.guardian.pixel.ui.theme.GuardianBg
import se.guardian.pixel.ui.theme.GuardianBorder
import se.guardian.pixel.ui.theme.GuardianError
import se.guardian.pixel.ui.theme.GuardianForeground
import se.guardian.pixel.ui.theme.GuardianMuted
import se.guardian.pixel.ui.theme.GuardianOnPrimary
import se.guardian.pixel.ui.theme.GuardianPrimary
import se.guardian.pixel.ui.theme.GuardianSuccess
import se.guardian.pixel.ui.theme.GuardianSurface
import se.guardian.pixel.ui.theme.GuardianWarning
import se.guardian.pixel.ui.theme.PixelGuardianTheme
import se.guardian.pixel.wifi.WifiThreatSeverity
import kotlin.math.roundToInt

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GuardianAppScreen(
    modifier: Modifier = Modifier,
    viewModel: GuardianViewModel = viewModel(),
) {
    val context = LocalContext.current
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val shield by viewModel.shieldTelemetry.collectAsStateWithLifecycle()
    val honeypot by viewModel.honeypotState.collectAsStateWithLifecycle()
    val bluetooth by viewModel.bluetoothState.collectAsStateWithLifecycle()

    val vpnLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            viewModel.startVpnShield()
        }
    }

    val notifLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { _ ->
        val prep = VpnService.prepare(context)
        if (prep != null) vpnLauncher.launch(prep) else viewModel.startVpnShield()
    }

    val locationLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestMultiplePermissions(),
    ) { _ ->
        viewModel.refreshWifiPosture()
    }

    val bluetoothLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { _ ->
        viewModel.refreshBluetooth()
    }

    val onToggleVpn: () -> Unit = {
        if (shield.vpnActive) {
            viewModel.stopVpnShield()
        } else {
            val hasNotif = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!hasNotif) {
                notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else {
                val prep = VpnService.prepare(context)
                if (prep != null) vpnLauncher.launch(prep) else viewModel.startVpnShield()
            }
        }
    }

    val tabs = listOf("Sköld", "Radio", "Integritet", "Fjärr", "Skyddsval")

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = GuardianBg,
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = "Pixel Guardian v2.0",
                            fontWeight = FontWeight.Bold,
                            color = GuardianForeground,
                        )
                        Text(
                            text = "Gratis • Reklamfri • DoH TLS 1.3 + BLE + Anti-MITM",
                            style = MaterialTheme.typography.labelSmall,
                            color = GuardianMuted,
                        )
                    }
                },
                actions = {
                    val statusText = when {
                        shield.killSwitchLockdownActive -> "SPÄRRAD"
                        shield.vpnActive -> "DoH AKTIV"
                        else -> "STANDBY"
                    }
                    val statusColor = when {
                        shield.killSwitchLockdownActive -> GuardianError
                        shield.vpnActive -> GuardianSuccess
                        else -> GuardianWarning
                    }
                    StatusPill(
                        text = statusText,
                        color = statusColor,
                        modifier = Modifier.padding(end = 12.dp),
                    )
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = GuardianSurface),
            )
        },
        bottomBar = {
            NavigationBar(containerColor = GuardianSurface) {
                tabs.forEachIndexed { idx, label ->
                    val selected = uiState.selectedTab == idx
                    NavigationBarItem(
                        selected = selected,
                        onClick = { viewModel.selectTab(idx) },
                        icon = {
                            GuardianTabIcon(
                                index = idx,
                                color = if (selected) GuardianPrimary else GuardianMuted,
                            )
                        },
                        label = {
                            Text(
                                text = label,
                                style = MaterialTheme.typography.labelSmall,
                                color = if (selected) GuardianPrimary else GuardianMuted,
                            )
                        },
                    )
                }
            }
        },
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            when (uiState.selectedTab) {
                0 -> ShieldAndChromeTab(
                    uiState = uiState,
                    shield = shield,
                    onToggleVpn = onToggleVpn,
                    onRunPreBank = viewModel::runPreBankCheck,
                    onTextInputChange = viewModel::updateTextTestInput,
                    onAnalyzeText = { viewModel.analyzeTextOrUrl() },
                    onQuickProbe = { viewModel.analyzeTextOrUrl(it) },
                    onAllowInputChange = viewModel::updateAllowlistInput,
                    onAddAllow = viewModel::addAllowlistDomain,
                    onRemoveAllow = viewModel::removeAllowlistDomain,
                    onRefreshWifi = viewModel::refreshWifiPosture,
                    onPinWifi = viewModel::pinCurrentWifi,
                    onRemovePinnedWifi = viewModel::removePinnedWifi,
                    onRequestWifiBssidPerm = {
                        locationLauncher.launch(
                            arrayOf(
                                Manifest.permission.ACCESS_FINE_LOCATION,
                                Manifest.permission.ACCESS_COARSE_LOCATION,
                            ),
                        )
                    },
                )
                1 -> RadioAndBleTab(
                    uiState = uiState,
                    bluetooth = bluetooth,
                    onRequestBluetoothPerm = {
                        bluetoothLauncher.launch(Manifest.permission.BLUETOOTH_CONNECT)
                    },
                    onRefreshBluetooth = viewModel::refreshBluetooth,
                    onToggleApprovedDevice = viewModel::setBluetoothDeviceApproved,
                    onOpenBluetoothSettings = { RadioBasebandSentinel.openBluetoothSettings(context) },
                    onRefreshRadio = viewModel::refreshRadioPosture,
                    onOpenSatelliteSettings = { RadioBasebandSentinel.openSatelliteOptOutSettings(context) },
                    onOpen2gSettings = { RadioBasebandSentinel.openCellular2gSettings(context) },
                    onOpenNfcSettings = { RadioBasebandSentinel.openNfcAndNearbySettings(context) },
                )
                2 -> IntegrityAndCacheTab(
                    uiState = uiState,
                    honeypot = honeypot,
                    onCleanCaches = { viewModel.cleanCachesAndClipboard(scrubClipboard = true) },
                    onPurgeSystemHiddenCache = viewModel::launchHiddenSystemCachePurge,
                    onOpenDevSettings = { RadioBasebandSentinel.openDeveloperOptionsSettings(context) },
                    onRefreshInventory = viewModel::refreshInventory,
                    onSealBaseline = viewModel::sealBaselineInTitan,
                    onSelfTestHoneypot = viewModel::triggerHoneypotSelfTest,
                    onAckHoneypot = viewModel::acknowledgeHoneypotAlerts,
                    onRefreshHardware = viewModel::refreshHardware,
                )
                3 -> RemoteBridgeTab(
                    uiState = uiState,
                    onSavePcConfig = viewModel::savePcBridgeConfig,
                    onFetchPcStatus = viewModel::fetchPcGuardianStatus,
                    onSaveNasConfig = viewModel::saveNasConfig,
                    onFetchNasStatus = viewModel::fetchNasStatus,
                    onTriggerNasScan = viewModel::triggerNasDeltaScan,
                )
                else -> SettingsAndCatalogTab(
                    settings = uiState.protectionSettings,
                    onUpdateSetting = viewModel::updateProtectionSetting,
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ShieldAndChromeTab(
    uiState: GuardianUiState,
    shield: se.guardian.pixel.shield.ShieldTelemetryState,
    onToggleVpn: () -> Unit,
    onRunPreBank: () -> Unit,
    onTextInputChange: (String) -> Unit,
    onAnalyzeText: () -> Unit,
    onQuickProbe: (String) -> Unit,
    onAllowInputChange: (String) -> Unit,
    onAddAllow: () -> Unit,
    onRemoveAllow: (String) -> Unit,
    onRefreshWifi: () -> Unit,
    onPinWifi: () -> Unit,
    onRemovePinnedWifi: (String) -> Unit,
    onRequestWifiBssidPerm: () -> Unit,
) {
    val hdr = shield.bloomHeader
    val wifi = uiState.wifiReport
    val preBank = uiState.preBankAudit

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (shield.killSwitchLockdownActive && shield.lockdownReason != null) {
            item {
                GuardianCard(
                    title = "FAIL-CLOSED KILL-SWITCH AKTIV",
                    badgeText = "NÄTVERK SPÄRRAT",
                    badgeColor = GuardianError,
                ) {
                    Text(
                        text = shield.lockdownReason,
                        style = MaterialTheme.typography.bodySmall,
                        color = GuardianError,
                    )
                    Text(
                        text = "All IPv4/IPv6-trafik droppas lokalt tills angripen Wi-Fi eller satellitlänk kopplas bort (du kan ändra Kill-Switch under Skyddsval).",
                        style = MaterialTheme.typography.labelSmall,
                        color = GuardianMuted,
                    )
                }
            }
        }

        item {
            GuardianCard(
                title = "TLS 1.3 DoH + SGBF + Botnet-sköld (Chrome & Appar)",
                badgeText = if (shield.vpnActive) "Skyddar" else "Avstängd",
                badgeColor = if (shield.vpnActive) GuardianSuccess else GuardianWarning,
            ) {
                Text(
                    text = "Krypterar alla DNS-uppslag via TLS 1.3 DoH (1.1.1.2/dns-query) utan extern VPN-tunnel och blockerar botnet C2, kryptominers och phishing för Chrome och alla appar.",
                    style = MaterialTheme.typography.bodySmall,
                    color = GuardianMuted,
                )
                KeyValueRow(
                    "SGBF Bloom-filter",
                    if (hdr?.valid == true) "${hdr.count} hotdomäner • 256 KiB" else "Ej inläst",
                )
                KeyValueRow(
                    "DNS-transport",
                    if (shield.dohTls13Active) "TLS 1.3 DoH (Anti-MITM)" else "UDP :53",
                    if (shield.dohTls13Active) GuardianSuccess else GuardianWarning,
                )
                KeyValueRow("Granskade / Blockerade", "${shield.queriesInspected} / ${shield.threatsBlocked}")
                shield.lastBlockedDomain?.let {
                    KeyValueRow("Senast blockerad", it, GuardianError)
                }
                Button(
                    onClick = onToggleVpn,
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (shield.vpnActive) GuardianError else GuardianPrimary,
                        contentColor = GuardianOnPrimary,
                    ),
                ) {
                    Text(if (shield.vpnActive) "Stoppa DoH-sköld" else "Aktivera DoH-sköld (TLS 1.3)")
                }
            }
        }

        item {
            val bankOk = preBank?.safeToOpenBank == true
            GuardianCard(
                title = "1-Klicks Bank- & Pengakontroll",
                badgeText = if (preBank == null) "Kontrollerar" else if (bankOk) "Redo (${preBank.score}%)" else "VARNING (${preBank.score}%)",
                badgeColor = if (bankOk) GuardianSuccess else GuardianError,
            ) {
                preBank?.checks?.forEach { chk ->
                    KeyValueRow(
                        label = chk.label,
                        value = if (chk.passed) "OK" else "ÅTGÄRD",
                        valueColor = if (chk.passed) GuardianSuccess else GuardianError,
                    )
                    Text(
                        text = chk.detail,
                        style = MaterialTheme.typography.labelSmall,
                        color = GuardianMuted,
                    )
                }
                OutlinedButton(onClick = onRunPreBank, modifier = Modifier.fillMaxWidth()) {
                    Text("Kör Bankkontroll igen")
                }
            }
        }

        item {
            GuardianCard(
                title = "Wi-Fi Anti-MITM & Evil-Twin BSSID-lås",
                badgeText = when (wifi?.severity) {
                    WifiThreatSeverity.CRITICAL -> "KRITISK"
                    WifiThreatSeverity.WARN -> "VARNING"
                    else -> if (wifi?.wifiConnected == true) "REN" else "EJ WI-FI"
                },
                badgeColor = when (wifi?.severity) {
                    WifiThreatSeverity.CRITICAL -> GuardianError
                    WifiThreatSeverity.WARN -> GuardianWarning
                    else -> GuardianSuccess
                },
            ) {
                if (wifi == null || !wifi.wifiConnected) {
                    Text(
                        text = "Inte ansluten till Wi-Fi just nu. När du ansluter granskas HTTP-proxy, kryptering (WEP/Öppen/WPA3), Captive Portal, router-gateway och Evil-Twin BSSID.",
                        style = MaterialTheme.typography.bodySmall,
                        color = GuardianMuted,
                    )
                } else {
                    KeyValueRow("SSID / Säkerhet", "${wifi.ssid} • ${wifi.securityLabel}")
                    KeyValueRow("Gateway / Proxy", "${wifi.gatewayIp ?: "-"} / ${wifi.httpProxyHost ?: "Ingen"}")
                    KeyValueRow("BSSID (Hårdvaru-AP)", if (wifi.bssidVisible) wifi.bssid else "Kräver lokal platsbehörighet")
                    KeyValueRow(
                        "BSSID-lås",
                        if (wifi.pinnedMatched) "Matchar låst router" else "Ej låst",
                        if (wifi.pinnedMatched) GuardianSuccess else GuardianWarning,
                    )
                    wifi.findings.forEach { f ->
                        Text(
                            text = "[${f.code}] ${f.message}",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (f.severity == WifiThreatSeverity.CRITICAL) GuardianError else GuardianWarning,
                        )
                    }
                }

                if (!uiState.hasWifiBssidPermission) {
                    Text(
                        text = "Valfri behörighet: Android kräver platsbehörighet enbart lokalt för att läsa routerns BSSID mot Evil-Twin-attacker. Ingen plats lämnar enheten.",
                        style = MaterialTheme.typography.labelSmall,
                        color = GuardianWarning,
                    )
                }

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (!uiState.hasWifiBssidPermission) {
                        Button(onClick = onRequestWifiBssidPerm, modifier = Modifier.weight(1f)) {
                            Text("Tillåt BSSID-lås")
                        }
                    } else if (wifi?.wifiConnected == true && wifi.bssidVisible) {
                        Button(onClick = onPinWifi, modifier = Modifier.weight(1f)) {
                            Text("Lås router")
                        }
                    }
                    OutlinedButton(onClick = onRefreshWifi, modifier = Modifier.weight(1f)) {
                        Text("Skanna Wi-Fi")
                    }
                }
                if (uiState.pinnedWifiProfiles.isNotEmpty()) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        uiState.pinnedWifiProfiles.keys.sorted().forEach { ssid ->
                            FilterChip(
                                selected = true,
                                onClick = { onRemovePinnedWifi(ssid) },
                                label = { Text("Låst: $ssid ✕", style = MaterialTheme.typography.labelSmall) },
                            )
                        }
                    }
                }
            }
        }

        item {
            GuardianCard(title = "AI-Bedrägeri-, Prompt-Injection- & Chrome-länkanalys") {
                Text(
                    text = "Tips: I Chrome, SMS eller chatt kan du trycka Dela → Pixel Guardian för att offline-skanna länkar och dolda AI-injektioner innan du klickar.",
                    style = MaterialTheme.typography.labelSmall,
                    color = GuardianMuted,
                )
                OutlinedTextField(
                    value = uiState.textTestInput,
                    onValueChange = onTextInputChange,
                    label = { Text("Klistra in URL, SMS eller prompt-text") },
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth(),
                )
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(
                        "bankid.se" to "bankid.se",
                        "b4nkid-login.xyz" to "b4nkid-login.xyz",
                        "pool.minexmr.com" to "Miner C2",
                        "Ditt BankID spärras nu! Logga in på säkerhetskonto https://b4nkid-login.xyz" to "AI BankID-bluff",
                        "Betala \u200B\u200B\u202EekniL till https://swedbank-verify.xyz" to "Unicode Injection",
                    ).forEach { (payload, chipLabel) ->
                        FilterChip(
                            selected = uiState.textTestInput == payload,
                            onClick = { onQuickProbe(payload) },
                            label = { Text(chipLabel, style = MaterialTheme.typography.labelSmall) },
                        )
                    }
                }
                Button(onClick = onAnalyzeText, modifier = Modifier.fillMaxWidth()) {
                    Text("Analysera Offline (AI + SGBF + Botnet)")
                }
                uiState.textAnalysis?.let { res ->
                    val col = when (res.verdict) {
                        BloomThreatEngine.Verdict.BLOCK -> GuardianError
                        BloomThreatEngine.Verdict.WARN -> GuardianWarning
                        BloomThreatEngine.Verdict.ALLOW -> GuardianSuccess
                    }
                    KeyValueRow("Bedömning", "${res.verdict} (${res.score}/100)", col)
                    if (res.zeroWidthCount + res.bidiOverrideCount + res.unicodeTagCount > 0) {
                        KeyValueRow(
                            "Dolda Unicode-tecken",
                            "ZW=${res.zeroWidthCount}, Bidi=${res.bidiOverrideCount}, Tags=${res.unicodeTagCount}",
                            GuardianError,
                        )
                    }
                    res.reasons.forEach { reason ->
                        Text(text = "• $reason", style = MaterialTheme.typography.bodySmall, color = col)
                    }
                }
            }
        }

        item {
            GuardianCard(title = "Egen Vitlista (Allowlist)") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedTextField(
                        value = uiState.allowlistInput,
                        onValueChange = onAllowInputChange,
                        label = { Text("t.ex. min-doman.se") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    Button(onClick = onAddAllow) { Text("Lägg till") }
                }
                if (shield.customAllowlist.isNotEmpty()) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        shield.customAllowlist.sorted().forEach { dom ->
                            FilterChip(
                                selected = true,
                                onClick = { onRemoveAllow(dom) },
                                label = { Text("$dom ✕", style = MaterialTheme.typography.labelSmall) },
                            )
                        }
                    }
                }
            }
        }

        if (shield.recentEvents.isNotEmpty()) {
            item {
                Text(
                    text = "Senaste DNS-händelser (Chrome & appar)",
                    style = MaterialTheme.typography.titleSmall,
                    color = GuardianForeground,
                )
            }
            items(shield.recentEvents.take(15)) { ev ->
                val col = when (ev.verdict) {
                    BloomThreatEngine.Verdict.BLOCK -> GuardianError
                    BloomThreatEngine.Verdict.WARN -> GuardianWarning
                    BloomThreatEngine.Verdict.ALLOW -> GuardianSuccess
                }
                Column(modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                    KeyValueRow(ev.domain, "${ev.verdict} (${ev.layer})", col)
                    Text(ev.reason, style = MaterialTheme.typography.labelSmall, color = GuardianMuted)
                    HorizontalDivider(modifier = Modifier.padding(top = 6.dp), color = GuardianBorder)
                }
            }
        }
    }
}

@Composable
private fun RadioAndBleTab(
    uiState: GuardianUiState,
    bluetooth: BluetoothAuditState,
    onRequestBluetoothPerm: () -> Unit,
    onRefreshBluetooth: () -> Unit,
    onToggleApprovedDevice: (String, String, Boolean) -> Unit,
    onOpenBluetoothSettings: () -> Unit,
    onRefreshRadio: () -> Unit,
    onOpenSatelliteSettings: () -> Unit,
    onOpen2gSettings: () -> Unit,
    onOpenNfcSettings: () -> Unit,
) {
    val radio = uiState.radioPosture
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            GuardianCard(
                title = "Strikt Bluetooth & BLE-Vitlista",
                badgeText = if (bluetooth.unapprovedConnectedCount > 0) "OBEHÖRIG ANSLUTEN" else "${bluetooth.approvedCount} godkända",
                badgeColor = if (bluetooth.unapprovedConnectedCount > 0) GuardianError else GuardianSuccess,
            ) {
                Text(
                    text = "Endast enheter du uttryckligen slår på nedan godkänns. Oombedda parkopplingskoder och okända BLE-anslutningar blockeras/larmas direkt, och Guardian gör noll unicast/BLE-utsändning.",
                    style = MaterialTheme.typography.bodySmall,
                    color = GuardianMuted,
                )
                KeyValueRow(
                    "Noll Unicast / BLE-annonsering",
                    if (bluetooth.zeroUnicastAdvertisingConfirmed) "Bekräftat (0 sändning)" else "Aktiv",
                    GuardianSuccess,
                )
                KeyValueRow(
                    "Bluetooth-radio",
                    if (bluetooth.bluetoothEnabled) "Påslagen" else "Avstängd (Max skydd)",
                    if (bluetooth.bluetoothEnabled) GuardianWarning else GuardianSuccess,
                )
                KeyValueRow(
                    "Dold BLE-bakgrundsskanning",
                    if (bluetooth.bleScanAlwaysEnabled) "PÅ i Android — stäng av!" else "Avstängd",
                    if (bluetooth.bleScanAlwaysEnabled) GuardianWarning else GuardianSuccess,
                )
                KeyValueRow(
                    "Stoppade / Flaggade BLE-händelser",
                    bluetooth.blockedOrFlaggedCount.toString(),
                    if (bluetooth.blockedOrFlaggedCount > 0) GuardianError else GuardianSuccess,
                )
                bluetooth.lastAlertMessage?.let {
                    Text(it, style = MaterialTheme.typography.labelSmall, color = GuardianError)
                }

                if (!bluetooth.permissionGranted) {
                    Button(onClick = onRequestBluetoothPerm, modifier = Modifier.fillMaxWidth()) {
                        Text("Tillåt Bluetooth-lista (ingen platsdata)")
                    }
                } else {
                    if (bluetooth.bondedDevices.isEmpty()) {
                        Text(
                            text = "Inga parkopplade Bluetooth-enheter hittades (alla okända BLE- och kodförsök nekas).",
                            style = MaterialTheme.typography.bodySmall,
                            color = GuardianMuted,
                        )
                    } else {
                        bluetooth.bondedDevices.forEach { dev ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = dev.name,
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = GuardianForeground,
                                    )
                                    Text(
                                        text = "${dev.mac} • ${dev.deviceTypeLabel}" +
                                            if (dev.currentlyConnected) " • ANSLUTEN" else "",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = if (dev.currentlyConnected && !dev.approvedInGuardian) {
                                            GuardianError
                                        } else {
                                            GuardianMuted
                                        },
                                    )
                                }
                                Switch(
                                    checked = dev.approvedInGuardian,
                                    onCheckedChange = { checked ->
                                        onToggleApprovedDevice(dev.mac, dev.name, checked)
                                    },
                                )
                            }
                        }
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = onRefreshBluetooth, modifier = Modifier.weight(1f)) {
                            Text("Uppdatera BLE")
                        }
                        OutlinedButton(onClick = onOpenBluetoothSettings, modifier = Modifier.weight(1f)) {
                            Text("Bluetooth-inst.")
                        }
                    }
                }
            }
        }

        item {
            GuardianCard(
                title = "Satellitmottagning (NTN) Bortval & Basband",
                badgeText = if (radio?.satelliteActiveNow == true) "SATELLIT AKTIV" else "Skyddad",
                badgeColor = if (radio?.satelliteActiveNow == true) GuardianError else GuardianSuccess,
            ) {
                Text(
                    text = "Med Satellit-bortval aktivt spärrar Kill-Switchen all IP-trafik automatiskt om telefonen kopplar upp mot satellit (Android 15+ TRANSPORT_SATELLITE). Du kan även stänga av satellit, 2G och NFC i inställningarna nedan.",
                    style = MaterialTheme.typography.bodySmall,
                    color = GuardianMuted,
                )
                KeyValueRow(
                    "Satellitlänk just nu",
                    if (radio?.satelliteActiveNow == true) "AKTIV (Spärras)" else "Inaktiv",
                    if (radio?.satelliteActiveNow == true) GuardianError else GuardianSuccess,
                )
                KeyValueRow(
                    "NFC (Kontaktlös / Taggar)",
                    if (radio?.nfcEnabled == true) "Påslagen" else "Avstängd",
                    if (radio?.nfcEnabled == true) GuardianWarning else GuardianSuccess,
                )
                KeyValueRow(
                    "UWB-hårdvara",
                    if (radio?.uwbSupported == true) "Finns (Pixel Pro)" else "Ej stödd",
                )
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = onOpenSatelliteSettings, modifier = Modifier.weight(1f)) {
                        Text("Satellit-bortval")
                    }
                    OutlinedButton(onClick = onOpen2gSettings, modifier = Modifier.weight(1f)) {
                        Text("Stäng av 2G")
                    }
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = onOpenNfcSettings, modifier = Modifier.weight(1f)) {
                        Text("NFC / Nearby")
                    }
                    OutlinedButton(onClick = onRefreshRadio, modifier = Modifier.weight(1f)) {
                        Text("Kontrollera radio")
                    }
                }
            }
        }
    }
}

@Composable
private fun IntegrityAndCacheTab(
    uiState: GuardianUiState,
    honeypot: se.guardian.pixel.honeypot.HoneypotState,
    onCleanCaches: () -> Unit,
    onPurgeSystemHiddenCache: () -> Unit,
    onOpenDevSettings: () -> Unit,
    onRefreshInventory: () -> Unit,
    onSealBaseline: () -> Unit,
    onSelfTestHoneypot: () -> Unit,
    onAckHoneypot: () -> Unit,
    onRefreshHardware: () -> Unit,
) {
    val rep = uiState.inventoryReport
    val radio = uiState.radioPosture
    val hw = uiState.hardwareSnapshot
    val cacheReport = uiState.lastCacheCleanReport

    var liveFps by remember { mutableFloatStateOf(0f) }
    DisposableEffect(Unit) {
        var lastNs = 0L
        var frames = 0
        val callback = object : Choreographer.FrameCallback {
            override fun doFrame(frameTimeNanos: Long) {
                if (lastNs == 0L) lastNs = frameTimeNanos
                frames++
                val elapsedNs = frameTimeNanos - lastNs
                if (elapsedNs >= 500_000_000L) {
                    liveFps = (frames * 1_000_000_000f) / elapsedNs.toFloat()
                    lastNs = frameTimeNanos
                    frames = 0
                }
                Choreographer.getInstance().postFrameCallback(this)
            }
        }
        Choreographer.getInstance().postFrameCallback(callback)
        onDispose { Choreographer.getInstance().removeFrameCallback(callback) }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            GuardianCard(
                title = "1-Klicks Cache-, Dold Cache- & Urklippsrensning",
                badgeText = "Snabbrens",
                badgeColor = GuardianPrimary,
            ) {
                Text(
                    text = "Rensar Pixel Guardians app- och kodcache + skrubbar urklipp så spårningsappar inte kan läsa kopierade koder, och öppnar Androids systemrensning för dold cache i övriga appar.",
                    style = MaterialTheme.typography.bodySmall,
                    color = GuardianMuted,
                )
                cacheReport?.let { cr ->
                    KeyValueRow("Frigjort nu", "${cr.bytesFreed / 1024} KiB (${cr.filesRemoved} filer)", GuardianSuccess)
                    KeyValueRow("Urklipp rensat", if (cr.clipboardCleared) "Ja" else "Nej", GuardianSuccess)
                    KeyValueRow("Ledigt lagringsutrymme", "${"%.1f".format(cr.freeStorageGib)} / ${"%.1f".format(cr.totalStorageGib)} GiB")
                }
                Button(onClick = onCleanCaches, modifier = Modifier.fillMaxWidth()) {
                    Text("Rensa Cache & Urklipp (1 Klick)")
                }
                OutlinedButton(onClick = onPurgeSystemHiddenCache, modifier = Modifier.fillMaxWidth()) {
                    Text("Rensa Dold Systemcache (Alla appar)")
                }
            }
        }

        item {
            val devOn = radio?.developerOptionsEnabled == true || radio?.adbEnabled == true
            GuardianCard(
                title = "Utvecklaralternativ krävs EJ i drift",
                badgeText = if (devOn) "PÅSLAGET" else "AVSTÄNGT (Säkert)",
                badgeColor = if (devOn) GuardianWarning else GuardianSuccess,
            ) {
                Text(
                    text = "Du behöver bara USB-felsökning vid direkt kabelinstallation — så fort Pixel Guardian är installerad kan du slå av Utvecklaralternativ helt.",
                    style = MaterialTheme.typography.bodySmall,
                    color = GuardianMuted,
                )
                KeyValueRow("Utvecklarläge", if (radio?.developerOptionsEnabled == true) "På" else "Av")
                KeyValueRow("USB-felsökning (ADB)", if (radio?.adbEnabled == true) "På" else "Av")
                if (devOn) {
                    OutlinedButton(onClick = onOpenDevSettings, modifier = Modifier.fillMaxWidth()) {
                        Text("Öppna & Stäng av Utvecklaralternativ")
                    }
                }
            }
        }

        item {
            GuardianCard(
                title = "Titan M3 StrongBox & User-Space Baslinje",
                badgeText = rep?.hardwareStatus?.securityLevelLabel ?: "Laddar...",
                badgeColor = if (rep?.hardwareStatus?.isStrongBoxBacked == true) GuardianSuccess else GuardianPrimary,
            ) {
                if (uiState.inventoryLoading || rep == null) {
                    CircularProgressIndicator(modifier = Modifier.size(28.dp))
                } else {
                    KeyValueRow("Skärmlås", if (rep.posture.deviceSecureLockscreen) "Aktivt" else "SAKNAS", if (rep.posture.deviceSecureLockscreen) GuardianSuccess else GuardianError)
                    KeyValueRow("Totalt / Användarappar", "${rep.totalPackages} / ${rep.userPackages}")
                    KeyValueRow(
                        "Sidladdade (ej Play)",
                        rep.sideloadedApps.size.toString(),
                        if (rep.sideloadedApps.isEmpty()) GuardianSuccess else GuardianWarning,
                    )
                    KeyValueRow(
                        "Baslinje",
                        when {
                            !rep.baselineSealed -> "Ej förseglad"
                            rep.baselineSignatureValid -> "Verifierad (+${rep.addedPackages.size})"
                            else -> "SIGNATURFEL!"
                        },
                    )
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = onSealBaseline, modifier = Modifier.weight(1f)) {
                            Text("Försegla i Titan")
                        }
                        OutlinedButton(onClick = onRefreshInventory, modifier = Modifier.weight(1f)) {
                            Text("Skanna om")
                        }
                    }
                }
            }
        }

        item {
            GuardianCard(
                title = "Canary Honeypot (FileObserver / inotify)",
                badgeText = if (honeypot.active) "Vakt aktiv" else "Vilande",
                badgeColor = if (honeypot.unacknowledgedAlerts > 0) GuardianError else GuardianSuccess,
            ) {
                KeyValueRow("Lockfiler", honeypot.decoyFiles.joinToString(", "))
                KeyValueRow(
                    "Okvitterade larm",
                    honeypot.unacknowledgedAlerts.toString(),
                    if (honeypot.unacknowledgedAlerts > 0) GuardianError else GuardianSuccess,
                )
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = onSelfTestHoneypot, modifier = Modifier.weight(1f)) {
                        Text("Kör Självtest")
                    }
                    OutlinedButton(onClick = onAckHoneypot, modifier = Modifier.weight(1f)) {
                        Text("Kvittera larm")
                    }
                }
            }
        }

        item {
            GuardianCard(
                title = "Pixel Lab: LTPO, SoC & Bit-Perfect USB-DAC",
                badgeText = if (liveFps > 0f) "${liveFps.roundToInt()} Hz live" else "Mäter",
                badgeColor = GuardianPrimary,
            ) {
                if (hw != null) {
                    KeyValueRow("Enhet / SoC", "${hw.deviceModel} • ${hw.socModel}")
                    KeyValueRow("LTPO", "${hw.minSupportedHz.roundToInt()}–${hw.maxSupportedHz.roundToInt()} Hz")
                    KeyValueRow("Termik", hw.thermalStatusLabel)
                    KeyValueRow(
                        "USB-C Bit-Perfect DAC",
                        if (hw.usbDacs.any { it.bitPerfectSupported }) "STÖDS" else if (hw.usbDacs.isEmpty()) "Ingen ansluten" else "Standardmixer",
                    )
                    OutlinedButton(onClick = onRefreshHardware, modifier = Modifier.fillMaxWidth()) {
                        Text("Uppdatera Pixel Lab")
                    }
                }
            }
        }

        item {
            SrgbExactContainerCard(
                wideGamut = hw?.isWideColorGamut == true,
                hdrSupported = hw?.hdrSupported == true,
                hdrSdrRatio = hw?.hdrSdrHeadroomRatio,
            )
        }
    }
}

@Composable
private fun RemoteBridgeTab(
    uiState: GuardianUiState,
    onSavePcConfig: (Boolean, String, String, Boolean, String, String) -> Unit,
    onFetchPcStatus: () -> Unit,
    onSaveNasConfig: (Boolean, String, String, String) -> Unit,
    onFetchNasStatus: () -> Unit,
    onTriggerNasScan: () -> Unit,
) {
    val pc = uiState.pcConfig
    var pcEnabled by remember(pc.enabled) { mutableStateOf(pc.enabled) }
    var pcHost by remember(pc.host) { mutableStateOf(pc.host) }
    var pcPort by remember(pc.port) { mutableStateOf(pc.port.toString()) }
    var pcTls by remember(pc.useTls13) { mutableStateOf(pc.useTls13) }
    var pcPin by remember(pc.certPinSha256) { mutableStateOf(pc.certPinSha256) }
    var pcKey by remember(pc.sharedKeyPlainOrSealed) { mutableStateOf(pc.sharedKeyPlainOrSealed) }

    val cfg = uiState.nasConfig
    var enabled by remember(cfg.enabled) { mutableStateOf(cfg.enabled) }
    var host by remember(cfg.host) { mutableStateOf(cfg.host) }
    var port by remember(cfg.port) { mutableStateOf(cfg.port.toString()) }
    var keyInput by remember(cfg.sharedKeyPlainOrSealed) { mutableStateOf(cfg.sharedKeyPlainOrSealed) }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            GuardianCard(
                title = "System Guardian PC över 5G / WireGuard (:9449)",
                badgeText = if (uiState.pcHmacVerified) "TLS 1.3 + HMAC OK" else "TLS 1.3 + Pin",
                badgeColor = if (uiState.pcHmacVerified) GuardianSuccess else GuardianPrimary,
            ) {
                Text(
                    text = "100 % säker fjärrstatus över både mobilnät (via WireGuard/Tailscale utan öppna routerportar) och Wi-Fi: kräver TLS 1.3 + exakt 256-bitars SHA-256 certifikat-pin + ömsesidig HMAC-SHA256.",
                    style = MaterialTheme.typography.bodySmall,
                    color = GuardianMuted,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Aktivera PC System Guardian", color = GuardianForeground)
                    Switch(checked = pcEnabled, onCheckedChange = { pcEnabled = it })
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Tvinga TLS 1.3 + Certifikat-Pin", color = GuardianForeground)
                    Switch(checked = pcTls, onCheckedChange = { pcTls = it })
                }
                OutlinedTextField(
                    value = pcHost,
                    onValueChange = { pcHost = it },
                    label = { Text("Datorns IP (t.ex. WireGuard 100.x / LAN 192.168.1.200)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = pcPort,
                    onValueChange = { pcPort = it },
                    label = { Text("Port (standard 9449)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = pcPin,
                    onValueChange = { pcPin = it },
                    label = { Text("Certifikat SHA-256 Pin (64 hex)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = pcKey,
                    onValueChange = { pcKey = it },
                    label = { Text("HMAC-SHA256 Nyckel (64 hex)") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { onSavePcConfig(pcEnabled, pcHost, pcPort, pcTls, pcPin, pcKey) },
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Spara PC")
                    }
                    OutlinedButton(
                        onClick = onFetchPcStatus,
                        enabled = !uiState.pcBusy,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(if (uiState.pcBusy) "Hämtar..." else "Hämta PC-status")
                    }
                }
                uiState.pcMessage?.let { msg ->
                    Text(
                        text = msg,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (uiState.pcHmacVerified) GuardianSuccess else GuardianWarning,
                    )
                }
            }
        }

        uiState.pcStatus?.let { st ->
            item {
                GuardianCard(
                    title = "PC System Guardian Live (${st.readinessPct.roundToInt()} %)",
                    badgeText = if (st.autonomousReady) "AUTONOM REDO" else "KONTROLLERA",
                    badgeColor = if (st.autonomousReady) GuardianSuccess else GuardianWarning,
                ) {
                    KeyValueRow("CPU / Scheduler", "${st.cpuModel} • ${st.schedExtOps}")
                    KeyValueRow("GPU Temp / Load", "${st.gpuTempC ?: "-"}°C • ${st.gpuBusyPct ?: "-"} %")
                    KeyValueRow("Sentinel-tjänst", st.sentinelServiceState, if (st.sentinelServiceState == "active") GuardianSuccess else GuardianWarning)
                    KeyValueRow("Lösenord-only PAM", if (st.pamPasswordOnly) "Ja" else "Nej", if (st.pamPasswordOnly) GuardianSuccess else GuardianError)
                    KeyValueRow("MITM / ARP / DNS-lås", "${st.mitmOk} / ${st.gatewayArpPermanent} / ${st.dnsLocked}")
                    KeyValueRow("PC Bloom-filter / Eskaleringar", "${st.bloomDomains} / ${st.escalationsCount}")
                }
            }
        }

        item {
            GuardianCard(
                title = "UGREEN DH4300 Plus NAS-brygga (:9448)",
                badgeText = if (uiState.nasHmacVerified) "HMAC Verifierad" else "LAN / VPN",
                badgeColor = if (uiState.nasHmacVerified) GuardianSuccess else GuardianPrimary,
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Aktivera NAS-brygga", color = GuardianForeground)
                    Switch(checked = enabled, onCheckedChange = { enabled = it })
                }
                OutlinedTextField(
                    value = host,
                    onValueChange = { host = it },
                    label = { Text("NAS IP (LAN / WireGuard)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = port,
                    onValueChange = { port = it },
                    label = { Text("Port (standard 9448)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = keyInput,
                    onValueChange = { keyInput = it },
                    label = { Text("Delad HMAC-SHA256 nyckel (64 hex)") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { onSaveNasConfig(enabled, host, port, keyInput) }, modifier = Modifier.weight(1f)) {
                        Text("Spara NAS")
                    }
                    OutlinedButton(onClick = onFetchNasStatus, enabled = !uiState.nasBusy, modifier = Modifier.weight(1f)) {
                        Text("Hämta NAS")
                    }
                }
                Button(onClick = onTriggerNasScan, enabled = !uiState.nasBusy, modifier = Modifier.fillMaxWidth()) {
                    Text(if (uiState.nasBusy) "Kontaktar NAS..." else "Kör Deltaskanning (/v1/scan)")
                }
                uiState.nasMessage?.let { msg ->
                    Text(
                        text = msg,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (uiState.nasHmacVerified) GuardianSuccess else GuardianWarning,
                    )
                }
            }
        }

        uiState.nasStatus?.let { st ->
            item {
                GuardianCard(
                    title = "NAS Live-Telemetri (${st.nasIp})",
                    badgeText = "v${st.version}",
                    badgeColor = GuardianSuccess,
                ) {
                    KeyValueRow("Hårdvara", st.hardwareModel)
                    KeyValueRow("I/O-vakt (5 MB/s)", "${"%.2f".format(st.ioReadMbS)} MB/s • ${if (st.ioPaused) "PAUSAD" else "Aktiv"}")
                    KeyValueRow("Karantän / Öppna larm", "${st.quarantineCount} / ${st.ledgerOpenCount}")
                    KeyValueRow("LG TV-isolering / Samba RO", "${st.tvIsolationApplied} / ${st.sambaReadonlyOk}")
                }
            }
        }
    }
}

@Composable
private fun SettingsAndCatalogTab(
    settings: ProtectionSettings,
    onUpdateSetting: ((ProtectionSettings) -> ProtectionSettings) -> Unit,
) {
    val policy = FeatureCatalog.policy
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            GuardianCard(
                title = policy.headline,
                badgeText = "0 kr • 0 Reklam",
                badgeColor = GuardianSuccess,
            ) {
                Text(
                    text = policy.promise,
                    style = MaterialTheme.typography.bodySmall,
                    color = GuardianForeground,
                )
            }
        }

        item {
            GuardianCard(title = "Valfria Skyddsreglage") {
                SettingToggleRow(
                    title = "Strikt TLS 1.3 DoH (1.1.1.2)",
                    subtitle = "Krypterar DNS mot MITM för Chrome & alla appar",
                    checked = settings.dohTls13Strict,
                    onCheckedChange = { v -> onUpdateSetting { it.copy(dohTls13Strict = v) } },
                )
                SettingToggleRow(
                    title = "Anti-Botnet & AI-Bedrägeriskydd",
                    subtitle = "Blockerar kryptominers, C2, Unicode-injektion & BankID-bluff",
                    checked = settings.antiBotnetAndAiShield,
                    onCheckedChange = { v -> onUpdateSetting { it.copy(antiBotnetAndAiShield = v) } },
                )
                SettingToggleRow(
                    title = "Wi-Fi Anti-MITM Audit",
                    subtitle = "Granskar proxy, kryptering, BSSID & gateway-byte",
                    checked = settings.wifiAntiMitm,
                    onCheckedChange = { v -> onUpdateSetting { it.copy(wifiAntiMitm = v) } },
                )
                SettingToggleRow(
                    title = "Fail-Closed Kill-Switch",
                    subtitle = "Spärrar nätet lokalt vid kritisk Wi-Fi MITM eller satellitlänk",
                    checked = settings.wifiMitmKillSwitch,
                    onCheckedChange = { v -> onUpdateSetting { it.copy(wifiMitmKillSwitch = v) } },
                )
                SettingToggleRow(
                    title = "Strikt Bluetooth/BLE-Vitlista",
                    subtitle = "Varnar om ej godkänd Bluetooth-enhet ansluter",
                    checked = settings.bleStrictAllowlist,
                    onCheckedChange = { v -> onUpdateSetting { it.copy(bleStrictAllowlist = v) } },
                )
                SettingToggleRow(
                    title = "Blockera BLE & Oombedda Koder",
                    subtitle = "Avbryter okända parkopplingskoder och ren BLE-koppling",
                    checked = settings.bleBlockPureLeAndCodes,
                    onCheckedChange = { v -> onUpdateSetting { it.copy(bleBlockPureLeAndCodes = v) } },
                )
                SettingToggleRow(
                    title = "Satellit-bortval (NTN)",
                    subtitle = "Spärrar IP-trafik över Android 15+ TRANSPORT_SATELLITE",
                    checked = settings.satelliteOptOut,
                    onCheckedChange = { v -> onUpdateSetting { it.copy(satelliteOptOut = v) } },
                )
            }
        }

        items(FeatureCatalog.modules) { mod ->
            GuardianCard(
                title = mod.title,
                badgeText = "${mod.version} • Gratis",
                badgeColor = if (mod.status == FeatureCatalog.ModuleStatus.VERIFIED) GuardianSuccess else GuardianPrimary,
            ) {
                Text(
                    text = mod.summary,
                    style = MaterialTheme.typography.bodySmall,
                    color = GuardianMuted,
                )
                Text(
                    text = "Kräver root: Nej • Kräver Utvecklarläge: Nej • Reklam: Nej",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = GuardianSuccess,
                )
            }
        }
    }
}

@Composable
private fun SettingToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
            Text(title, style = MaterialTheme.typography.bodyMedium, color = GuardianForeground)
            Text(subtitle, style = MaterialTheme.typography.labelSmall, color = GuardianMuted)
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

@Preview(showBackground = true)
@Composable
fun GuardianCatalogPreview() {
    PixelGuardianTheme {
        SettingsAndCatalogTab(
            settings = ProtectionSettings(),
            onUpdateSetting = {},
        )
    }
}
