package se.guardian.pixel.radio

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.nfc.NfcAdapter
import android.os.Build
import android.provider.Settings

data class RadioBasebandPosture(
    val satelliteApiSupported: Boolean,
    val satelliteActiveNow: Boolean,
    val nfcSupported: Boolean,
    val nfcEnabled: Boolean,
    val uwbSupported: Boolean,
    val adbEnabled: Boolean,
    val developerOptionsEnabled: Boolean,
)

/**
 * Monitors NTN Satellite transport (API 35+), NFC, UWB, 2G baseband settings,
 * and confirms Developer Options / ADB are not needed during daily protection.
 */
object RadioBasebandSentinel {

    @SuppressLint("NewApi")
    fun hasSatelliteTransport(caps: NetworkCapabilities?): Boolean {
        if (caps == null) return false
        return if (Build.VERSION.SDK_INT >= 35) {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_SATELLITE)
        } else {
            false
        }
    }

    fun inspect(context: Context): RadioBasebandPosture {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val caps = cm?.activeNetwork?.let { cm.getNetworkCapabilities(it) }
        val satActive = hasSatelliteTransport(caps)

        val nfcAdapter = runCatching { NfcAdapter.getDefaultAdapter(context) }.getOrNull()
        val uwb = runCatching { context.packageManager.hasSystemFeature("android.hardware.uwb") }
            .getOrDefault(false)
        val cr = context.contentResolver
        val adb = runCatching { Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1 }
            .getOrDefault(false)
        val dev = runCatching { Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1 }
            .getOrDefault(false)

        return RadioBasebandPosture(
            satelliteApiSupported = Build.VERSION.SDK_INT >= 35,
            satelliteActiveNow = satActive,
            nfcSupported = nfcAdapter != null,
            nfcEnabled = nfcAdapter?.isEnabled == true,
            uwbSupported = uwb,
            adbEnabled = adb,
            developerOptionsEnabled = dev,
        )
    }

    fun openSatelliteOptOutSettings(context: Context) {
        launchSettingsSafely(
            context,
            listOf(
                "android.settings.SATELLITE_SETTING",
                Settings.ACTION_NETWORK_OPERATOR_SETTINGS,
                Settings.ACTION_WIRELESS_SETTINGS,
                Settings.ACTION_SETTINGS,
            ),
        )
    }

    fun openCellular2gSettings(context: Context) {
        launchSettingsSafely(
            context,
            listOf(
                Settings.ACTION_NETWORK_OPERATOR_SETTINGS,
                Settings.ACTION_WIRELESS_SETTINGS,
                Settings.ACTION_SETTINGS,
            ),
        )
    }

    fun openNfcAndNearbySettings(context: Context) {
        launchSettingsSafely(
            context,
            listOf(
                Settings.ACTION_NFC_SETTINGS,
                Settings.ACTION_WIRELESS_SETTINGS,
                Settings.ACTION_SETTINGS,
            ),
        )
    }

    fun openBluetoothSettings(context: Context) {
        launchSettingsSafely(
            context,
            listOf(
                Settings.ACTION_BLUETOOTH_SETTINGS,
                Settings.ACTION_SETTINGS,
            ),
        )
    }

    fun openDeveloperOptionsSettings(context: Context) {
        launchSettingsSafely(
            context,
            listOf(
                Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS,
                Settings.ACTION_DEVICE_INFO_SETTINGS,
                Settings.ACTION_SETTINGS,
            ),
        )
    }

    private fun launchSettingsSafely(context: Context, actions: List<String>) {
        val pm = context.packageManager
        for (action in actions) {
            val intent = Intent(action).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (pm.resolveActivity(intent, 0) != null) {
                runCatching {
                    context.startActivity(intent)
                    return
                }
            }
        }
    }
}
