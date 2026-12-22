package se.guardian.pixel.integrity

import android.app.Activity
import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal

data class BiometricCapability(
    val strongAvailable: Boolean,
    val statusLabel: String,
)

/**
 * Enforces Android Biometric Class 3 (BIOMETRIC_STRONG: Fingerprint + Pixel Face Unlock)
 * without ever falling back to DEVICE_CREDENTIAL (no PIN/code prompt inside System Guardian).
 */
object BiometricAppGate {

    private const val PREFS = "system_guardian_biometric_prefs"
    private const val KEY_LOCK_ENABLED = "biometric_gate_enabled"

    fun isGateEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_LOCK_ENABLED, false)

    fun setGateEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_LOCK_ENABLED, enabled)
            .apply()
    }

    fun capability(context: Context): BiometricCapability {
        val mgr = context.getSystemService(BiometricManager::class.java)
            ?: return BiometricCapability(false, "Biometritjänst ej tillgänglig")
        return when (mgr.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
            BiometricManager.BIOMETRIC_SUCCESS ->
                BiometricCapability(true, "Klass 3 redo (Fingeravtryck / Ansikte — utan kod)")
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED ->
                BiometricCapability(false, "Registrera fingeravtryck eller ansikte i Androids inställningar")
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE ->
                BiometricCapability(false, "Biometri-hårdvara tillfälligt upptagen")
            BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED ->
                BiometricCapability(false, "Säkerhetsuppdatering krävs för Klass 3-sensor")
            else ->
                BiometricCapability(false, "Klass 3-biometri saknas på denna enhet")
        }
    }

    fun authenticateStrongOnly(
        activity: Activity,
        title: String = "System Guardian",
        subtitle: String = "Lås upp med Fingeravtryck eller Ansikte (Klass 3)",
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) {
        val cap = capability(activity)
        if (!cap.strongAvailable) {
            onError(cap.statusLabel)
            return
        }

        val prompt = BiometricPrompt.Builder(activity)
            .setTitle(title)
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButton("Avbryt", activity.mainExecutor) { _, _ ->
                onError("Biometrisk verifiering avbruten.")
            }
            .build()

        prompt.authenticate(
            CancellationSignal(),
            activity.mainExecutor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    onSuccess()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError(errString.toString())
                }

                override fun onAuthenticationFailed() {
                    // Prompt stays active for the user's next finger/face attempt
                }
            },
        )
    }
}
