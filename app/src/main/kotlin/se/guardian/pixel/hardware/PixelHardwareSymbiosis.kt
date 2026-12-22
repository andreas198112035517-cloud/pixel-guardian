package se.guardian.pixel.hardware

import android.content.Context
import android.hardware.display.DisplayManager
import android.media.AudioDeviceInfo
import android.media.AudioManager
import android.media.AudioMixerAttributes
import android.os.Build
import android.os.PowerManager
import android.view.Display

data class UsbDacInfo(
    val productName: String,
    val bitPerfectSupported: Boolean,
    val bitPerfectRatesHz: List<Int>,
    val allSampleRatesHz: List<Int>,
)

data class PixelHardwareSnapshot(
    val deviceModel: String,
    val socModel: String,
    val androidRelease: String,
    val cpuCores: Int,
    val thermalStatusLabel: String,
    val thermalThrottledForSweeps: Boolean,
    val currentRefreshHz: Float,
    val minSupportedHz: Float,
    val maxSupportedHz: Float,
    val isLtpoVariable: Boolean,
    val isWideColorGamut: Boolean,
    val hdrSupported: Boolean,
    val hdrTypes: List<String>,
    val hdrSdrHeadroomRatio: Float?,
    val usbDacs: List<UsbDacInfo>,
)

/**
 * Inspects Pixel 11 Pro / Android 14–17 Super Actua OLED HDR/LTPO capabilities,
 * USB-C bit-perfect audio mixer attributes (API 34+), and Tensor G6 thermal state.
 */
object PixelHardwareSymbiosis {

    fun snapshot(context: Context): PixelHardwareSnapshot {
        val displayMgr = context.getSystemService(DisplayManager::class.java)
        val display = displayMgr?.getDisplay(Display.DEFAULT_DISPLAY)

        val modes = display?.supportedModes?.toList().orEmpty()
        val currentHz = display?.mode?.refreshRate ?: 60f
        val minHz = modes.minOfOrNull { it.refreshRate } ?: currentHz
        val maxHz = modes.maxOfOrNull { it.refreshRate } ?: currentHz
        val isLtpo = (maxHz - minHz) >= 29f

        val hdrCaps = display?.hdrCapabilities
        val supportedHdrTypes = hdrCaps?.supportedHdrTypes?.map { hdrTypeName(it) }.orEmpty()
        val hdrSupported = display?.isHdr == true || supportedHdrTypes.isNotEmpty()
        val hdrSdrRatio = if (display != null && display.isHdrSdrRatioAvailable) {
            display.hdrSdrRatio
        } else {
            null
        }

        val audioMgr = context.getSystemService(AudioManager::class.java)
        val usbDacs = inspectUsbDacs(audioMgr)

        val powerMgr = context.getSystemService(PowerManager::class.java)
        val thermal = powerMgr?.currentThermalStatus ?: PowerManager.THERMAL_STATUS_NONE

        val socModel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            Build.SOC_MODEL.takeIf { it.isNotBlank() && it != Build.UNKNOWN } ?: Build.HARDWARE
        } else {
            Build.HARDWARE
        }

        return PixelHardwareSnapshot(
            deviceModel = "${Build.MANUFACTURER} ${Build.MODEL}",
            socModel = socModel,
            androidRelease = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})",
            cpuCores = Runtime.getRuntime().availableProcessors(),
            thermalStatusLabel = thermalStatusLabel(thermal),
            thermalThrottledForSweeps = thermal >= PowerManager.THERMAL_STATUS_MODERATE,
            currentRefreshHz = currentHz,
            minSupportedHz = minHz,
            maxSupportedHz = maxHz,
            isLtpoVariable = isLtpo,
            isWideColorGamut = context.resources.configuration.isScreenWideColorGamut,
            hdrSupported = hdrSupported,
            hdrTypes = supportedHdrTypes,
            hdrSdrHeadroomRatio = hdrSdrRatio,
            usbDacs = usbDacs,
        )
    }

    private fun inspectUsbDacs(audioMgr: AudioManager?): List<UsbDacInfo> {
        if (audioMgr == null) return emptyList()
        val devices = runCatching {
            audioMgr.getDevices(AudioManager.GET_DEVICES_OUTPUTS)
        }.getOrNull() ?: return emptyList()

        return devices.filter {
            it.type == AudioDeviceInfo.TYPE_USB_DEVICE ||
                it.type == AudioDeviceInfo.TYPE_USB_HEADSET ||
                it.type == AudioDeviceInfo.TYPE_USB_ACCESSORY
        }.map { dev ->
            val attrs = runCatching { audioMgr.getSupportedMixerAttributes(dev) }.getOrDefault(emptyList())
            val bitPerfectRates = attrs
                .filter { it.mixerBehavior == AudioMixerAttributes.MIXER_BEHAVIOR_BIT_PERFECT }
                .map { it.format.sampleRate }
                .distinct()
                .sorted()
            val allRates = (dev.sampleRates.toList() + attrs.map { it.format.sampleRate })
                .filter { it > 0 }
                .distinct()
                .sorted()

            UsbDacInfo(
                productName = dev.productName?.toString()?.ifBlank { "USB-C DAC" } ?: "USB-C DAC",
                bitPerfectSupported = bitPerfectRates.isNotEmpty(),
                bitPerfectRatesHz = bitPerfectRates,
                allSampleRatesHz = allRates,
            )
        }
    }

    private fun hdrTypeName(type: Int): String = when (type) {
        Display.HdrCapabilities.HDR_TYPE_DOLBY_VISION -> "Dolby Vision"
        Display.HdrCapabilities.HDR_TYPE_HDR10 -> "HDR10 (PQ)"
        Display.HdrCapabilities.HDR_TYPE_HDR10_PLUS -> "HDR10+"
        Display.HdrCapabilities.HDR_TYPE_HLG -> "HLG"
        else -> "HDR ($type)"
    }

    private fun thermalStatusLabel(status: Int): String = when (status) {
        PowerManager.THERMAL_STATUS_NONE -> "Kall / Normal"
        PowerManager.THERMAL_STATUS_LIGHT -> "Lätt belastning"
        PowerManager.THERMAL_STATUS_MODERATE -> "Måttlig (pausar bakgrundsskanning)"
        PowerManager.THERMAL_STATUS_SEVERE -> "Varm (pausad)"
        PowerManager.THERMAL_STATUS_CRITICAL -> "Kritisk värme"
        PowerManager.THERMAL_STATUS_EMERGENCY, PowerManager.THERMAL_STATUS_SHUTDOWN -> "Nödskydd"
        else -> "Okänd ($status)"
    }
}
