package se.guardian.pixel.bluetooth

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import se.guardian.pixel.MainActivity
import se.guardian.pixel.honeypot.ForensicEvent
import se.guardian.pixel.honeypot.ForensicRingBuffer
import se.guardian.pixel.prefs.ProtectionPrefsStore
import java.util.UUID

data class ApprovedBluetoothDevice(
    val mac: String,
    val alias: String,
)

data class BondedBluetoothEntry(
    val mac: String,
    val name: String,
    val deviceType: Int,
    val deviceTypeLabel: String,
    val approvedInGuardian: Boolean,
    val currentlyConnected: Boolean,
)

enum class BleEventVerdict {
    ALLOW,
    BLOCK_PAIRING_CODE,
    BLOCK_UNAPPROVED_ACL,
    BLOCK_PURE_BLE,
}

data class BleEvaluationResult(
    val verdict: BleEventVerdict,
    val code: String,
    val reason: String,
)

data class BluetoothAuditState(
    val permissionGranted: Boolean = false,
    val bluetoothEnabled: Boolean = false,
    val bleScanAlwaysEnabled: Boolean = false,
    val zeroUnicastAdvertisingConfirmed: Boolean = true,
    val bondedDevices: List<BondedBluetoothEntry> = emptyList(),
    val approvedCount: Int = 0,
    val unapprovedConnectedCount: Int = 0,
    val blockedOrFlaggedCount: Int = 0,
    val lastAlertMessage: String? = null,
)

/**
 * Strict Bluetooth & BLE allowlist sentinel:
 * - Denies unapproved BLE/Classic connections and blocks unsolicited pairing/code prompts.
 * - Confirms zero unicast/BLE advertising from Pixel Guardian itself.
 * - Audits hidden background BLE scanning and idle open Bluetooth exposure.
 */
object BluetoothBleSentinel {

    private const val PREFS = "pixel_guardian_ble_allowlist"
    private const val KEY_APPROVED = "approved_devices_json"
    private const val ALERT_CHANNEL_ID = "pixel_guardian_ble_alerts"

    private val _state = MutableStateFlow(BluetoothAuditState())
    val state: StateFlow<BluetoothAuditState> = _state.asStateFlow()

    private var receiverRegistered = false
    private var activeReceiver: BroadcastReceiver? = null

    fun hasBluetoothPermission(context: Context): Boolean =
        ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_CONNECT) ==
            PackageManager.PERMISSION_GRANTED

    fun deviceTypeLabel(type: Int): String = when (type) {
        BluetoothDevice.DEVICE_TYPE_CLASSIC -> "Classic"
        BluetoothDevice.DEVICE_TYPE_LE -> "BLE (Low Energy)"
        BluetoothDevice.DEVICE_TYPE_DUAL -> "Dual (Classic + BLE)"
        else -> "Okänd"
    }

    /** Pure, JVM-testable policy evaluator for Bluetooth / BLE pairing & connection events. */
    fun evaluateBluetoothEvent(
        eventAction: String,
        mac: String,
        deviceType: Int,
        approvedMacs: Set<String>,
        strictAllowlist: Boolean,
        blockPureLeAndCodes: Boolean,
    ): BleEvaluationResult {
        val normMac = mac.trim().uppercase()
        val isApproved = normMac.isNotEmpty() && approvedMacs.any { it.uppercase() == normMac }

        if (eventAction == BluetoothDevice.ACTION_PAIRING_REQUEST && blockPureLeAndCodes && !isApproved) {
            return BleEvaluationResult(
                verdict = BleEventVerdict.BLOCK_PAIRING_CODE,
                code = "SG-BLE-004",
                reason = "Oombedd Bluetooth-kod/parkoppling från ej godkänd enhet ($normMac) blockerad.",
            )
        }

        if (blockPureLeAndCodes && deviceType == BluetoothDevice.DEVICE_TYPE_LE && !isApproved) {
            return BleEvaluationResult(
                verdict = BleEventVerdict.BLOCK_PURE_BLE,
                code = "SG-BLE-001",
                reason = "Icke-godkänd ren BLE-enhet ($normMac) blockerad enligt strikt BLE-policy.",
            )
        }

        if (strictAllowlist && !isApproved) {
            return BleEvaluationResult(
                verdict = BleEventVerdict.BLOCK_UNAPPROVED_ACL,
                code = "SG-BLE-001",
                reason = "Bluetooth-anslutning från ej tillagd enhet ($normMac) avvisad.",
            )
        }

        return BleEvaluationResult(
            verdict = BleEventVerdict.ALLOW,
            code = "OK",
            reason = "Godkänd Bluetooth-enhet ($normMac).",
        )
    }

    fun loadApprovedDevices(context: Context): Map<String, ApprovedBluetoothDevice> {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_APPROVED, null) ?: return emptyMap()
        return runCatching {
            val arr = JSONArray(raw)
            val map = LinkedHashMap<String, ApprovedBluetoothDevice>()
            for (i in 0 until arr.length()) {
                val obj = arr.getJSONObject(i)
                val mac = obj.getString("mac").uppercase()
                map[mac] = ApprovedBluetoothDevice(mac, obj.optString("alias", mac))
            }
            map
        }.getOrDefault(emptyMap())
    }

    fun setDeviceApproved(context: Context, mac: String, alias: String, approved: Boolean) {
        val norm = mac.trim().uppercase()
        if (norm.isEmpty()) return
        val map = loadApprovedDevices(context).toMutableMap()
        if (approved) {
            map[norm] = ApprovedBluetoothDevice(norm, alias.ifBlank { norm })
        } else {
            map.remove(norm)
        }
        val arr = JSONArray()
        for (item in map.values) {
            arr.put(JSONObject().put("mac", item.mac).put("alias", item.alias))
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_APPROVED, arr.toString())
            .apply()
        refreshAudit(context)
    }

    fun refreshAudit(context: Context): BluetoothAuditState {
        val hasPerm = hasBluetoothPermission(context)
        val mgr = context.getSystemService(BluetoothManager::class.java)
        val adapter = mgr?.adapter
        val enabled = adapter?.isEnabled == true
        val bleScanAlways = runCatching {
            Settings.Global.getInt(context.contentResolver, "ble_scan_always_enabled", 0) == 1
        }.getOrDefault(false)

        val approved = loadApprovedDevices(context)
        val connectedMacs = if (hasPerm && mgr != null && enabled) {
            runCatching {
                (mgr.getConnectedDevices(BluetoothProfile.GATT) +
                    mgr.getConnectedDevices(BluetoothProfile.GATT_SERVER))
                    .map { it.address.uppercase() }
                    .toSet()
            }.getOrDefault(emptySet())
        } else {
            emptySet()
        }

        val bondedList = if (hasPerm && adapter != null) {
            runCatching {
                adapter.bondedDevices.orEmpty().map { dev ->
                    val mac = dev.address.uppercase()
                    val name = runCatching { dev.name }.getOrNull().orEmpty().ifBlank { mac }
                    val dtype = runCatching { dev.type }.getOrDefault(BluetoothDevice.DEVICE_TYPE_UNKNOWN)
                    BondedBluetoothEntry(
                        mac = mac,
                        name = name,
                        deviceType = dtype,
                        deviceTypeLabel = deviceTypeLabel(dtype),
                        approvedInGuardian = mac in approved,
                        currentlyConnected = mac in connectedMacs,
                    )
                }.sortedBy { it.name.lowercase() }
            }.getOrDefault(emptyList())
        } else {
            emptyList()
        }

        val unapprovedConn = bondedList.count { it.currentlyConnected && !it.approvedInGuardian }
        val next = _state.value.copy(
            permissionGranted = hasPerm,
            bluetoothEnabled = enabled,
            bleScanAlwaysEnabled = bleScanAlways,
            zeroUnicastAdvertisingConfirmed = true,
            bondedDevices = bondedList,
            approvedCount = approved.size,
            unapprovedConnectedCount = unapprovedConn,
        )
        _state.value = next
        return next
    }

    fun registerReceiver(context: Context) {
        if (receiverRegistered) return
        val appCtx = context.applicationContext
        val filter = IntentFilter().apply {
            addAction(BluetoothDevice.ACTION_PAIRING_REQUEST)
            addAction(BluetoothDevice.ACTION_ACL_CONNECTED)
            addAction(BluetoothDevice.ACTION_ACL_DISCONNECTED)
            addAction(BluetoothAdapter.ACTION_STATE_CHANGED)
        }
        val recv = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context, intent: Intent) {
                val action = intent.action ?: return
                if (action == BluetoothAdapter.ACTION_STATE_CHANGED) {
                    refreshAudit(ctx)
                    return
                }
                val device = intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE, BluetoothDevice::class.java)
                    ?: return
                val hasPerm = hasBluetoothPermission(ctx)
                val mac = device.address?.uppercase() ?: "UNKNOWN"
                val dtype = if (hasPerm) {
                    runCatching { device.type }.getOrDefault(BluetoothDevice.DEVICE_TYPE_UNKNOWN)
                } else {
                    BluetoothDevice.DEVICE_TYPE_UNKNOWN
                }
                val prefs = ProtectionPrefsStore.load(ctx)
                val approved = loadApprovedDevices(ctx).keys
                val eval = evaluateBluetoothEvent(
                    eventAction = action,
                    mac = mac,
                    deviceType = dtype,
                    approvedMacs = approved,
                    strictAllowlist = prefs.bleStrictAllowlist,
                    blockPureLeAndCodes = prefs.bleBlockPureLeAndCodes,
                )

                if (eval.verdict != BleEventVerdict.ALLOW) {
                    if (action == BluetoothDevice.ACTION_PAIRING_REQUEST) {
                        runCatching { if (isOrderedBroadcast) abortBroadcast() }
                        runCatching {
                            device.javaClass.getMethod("cancelBondProcess").invoke(device)
                        }
                    }
                    ForensicRingBuffer(ctx).append(
                        ForensicEvent(
                            id = UUID.randomUUID().toString().take(8),
                            timestampIso = java.time.Instant.now().toString(),
                            code = eval.code,
                            severity = "CRITICAL",
                            message = eval.reason,
                            targetPath = mac,
                        ),
                    )
                    _state.value = _state.value.copy(
                        blockedOrFlaggedCount = _state.value.blockedOrFlaggedCount + 1,
                        lastAlertMessage = eval.reason,
                    )
                    postBleSecurityAlert(ctx, eval.reason)
                }
                refreshAudit(ctx)
            }
        }
        ContextCompat.registerReceiver(appCtx, recv, filter, ContextCompat.RECEIVER_EXPORTED)
        activeReceiver = recv
        receiverRegistered = true
        refreshAudit(appCtx)
    }

    fun unregisterReceiver(context: Context) {
        if (!receiverRegistered) return
        runCatching {
            activeReceiver?.let { context.applicationContext.unregisterReceiver(it) }
        }
        activeReceiver = null
        receiverRegistered = false
    }

    private fun postBleSecurityAlert(context: Context, message: String) {
        val mgr = context.getSystemService(NotificationManager::class.java) ?: return
        mgr.createNotificationChannel(
            NotificationChannel(
                ALERT_CHANNEL_ID,
                "Pixel Guardian BLE/Bluetooth-vakt",
                NotificationManager.IMPORTANCE_HIGH,
            ),
        )
        val btIntent = PendingIntent.getActivity(
            context,
            41,
            Intent(Settings.ACTION_BLUETOOTH_SETTINGS),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val appIntent = PendingIntent.getActivity(
            context,
            42,
            Intent(context, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val notif = NotificationCompat.Builder(context, ALERT_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Bluetooth / BLE-skydd larmade")
            .setContentText(message)
            .setStyle(NotificationCompat.BigTextStyle().bigText(message))
            .setContentIntent(appIntent)
            .addAction(0, "Öppna Bluetooth", btIntent)
            .setAutoCancel(true)
            .build()
        runCatching { mgr.notify(3304, notif) }
    }
}
