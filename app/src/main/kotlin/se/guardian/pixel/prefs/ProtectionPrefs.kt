package se.guardian.pixel.prefs

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class ProtectionSettings(
    val dohTls13Strict: Boolean = true,
    val allowUdp53Fallback: Boolean = false,
    val antiBotnetAndAiShield: Boolean = true,
    val wifiAntiMitm: Boolean = true,
    val wifiMitmKillSwitch: Boolean = true,
    val bleStrictAllowlist: Boolean = true,
    val bleBlockPureLeAndCodes: Boolean = true,
    val satelliteOptOut: Boolean = true,
)

/**
 * Local-only user toggles for every Pixel Guardian v2.0 protection layer.
 */
object ProtectionPrefsStore {
    private const val PREFS = "pixel_guardian_protection_prefs_v2"
    private const val K_DOH = "doh_tls13_strict"
    private const val K_UDP_FB = "allow_udp53_fallback"
    private const val K_AI_BOTNET = "anti_botnet_ai_shield"
    private const val K_WIFI_MITM = "wifi_anti_mitm"
    private const val K_WIFI_KILL = "wifi_mitm_kill_switch"
    private const val K_BLE_ALLOW = "ble_strict_allowlist"
    private const val K_BLE_CODE_BLOCK = "ble_block_pure_le_and_codes"
    private const val K_SAT_OPT_OUT = "satellite_opt_out"

    private val _state = MutableStateFlow(ProtectionSettings())
    val state: StateFlow<ProtectionSettings> = _state.asStateFlow()

    fun load(context: Context): ProtectionSettings {
        val p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val loaded = ProtectionSettings(
            dohTls13Strict = p.getBoolean(K_DOH, true),
            allowUdp53Fallback = p.getBoolean(K_UDP_FB, false),
            antiBotnetAndAiShield = p.getBoolean(K_AI_BOTNET, true),
            wifiAntiMitm = p.getBoolean(K_WIFI_MITM, true),
            wifiMitmKillSwitch = p.getBoolean(K_WIFI_KILL, true),
            bleStrictAllowlist = p.getBoolean(K_BLE_ALLOW, true),
            bleBlockPureLeAndCodes = p.getBoolean(K_BLE_CODE_BLOCK, true),
            satelliteOptOut = p.getBoolean(K_SAT_OPT_OUT, true),
        )
        _state.value = loaded
        return loaded
    }

    fun update(context: Context, transform: (ProtectionSettings) -> ProtectionSettings): ProtectionSettings {
        val current = load(context)
        val next = transform(current)
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(K_DOH, next.dohTls13Strict)
            .putBoolean(K_UDP_FB, next.allowUdp53Fallback)
            .putBoolean(K_AI_BOTNET, next.antiBotnetAndAiShield)
            .putBoolean(K_WIFI_MITM, next.wifiAntiMitm)
            .putBoolean(K_WIFI_KILL, next.wifiMitmKillSwitch)
            .putBoolean(K_BLE_ALLOW, next.bleStrictAllowlist)
            .putBoolean(K_BLE_CODE_BLOCK, next.bleBlockPureLeAndCodes)
            .putBoolean(K_SAT_OPT_OUT, next.satelliteOptOut)
            .apply()
        _state.value = next
        return next
    }
}
