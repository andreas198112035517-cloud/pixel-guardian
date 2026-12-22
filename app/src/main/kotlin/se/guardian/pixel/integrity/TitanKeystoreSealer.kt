package se.guardian.pixel.integrity

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

data class SealSignatureResult(
    val signatureHex: String,
    val isStrongBoxBacked: Boolean,
    val securityLevelLabel: String,
)

data class HardwareKeyStatus(
    val sealKeyReady: Boolean,
    val vaultKeyReady: Boolean,
    val isStrongBoxBacked: Boolean,
    val securityLevelLabel: String,
)

/**
 * Android Keystore hardware-backed signer & vault targeting Pixel's Titan M3 StrongBox
 * with transparent fallback to hardware TEE on devices without StrongBox.
 */
class TitanKeystoreSealer {

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val SEAL_KEY_ALIAS = "pixel_guardian_seal_v1"
        private const val VAULT_KEY_ALIAS = "pixel_guardian_vault_v1"
        private const val GCM_TAG_BITS = 128
        private const val GCM_IV_BYTES = 12
        private const val BIND_PREFS = "system_guardian_device_bind"
        private const val KEY_DEVICE_SEED = "titan_seed_hex"
        private val HEX_CHARS = "0123456789abcdef".toCharArray()
    }

    /**
     * Derives a non-exportable hardware-bound identity (SG-TITAN-...) signed by the local
     * StrongBox/TEE key so cookies, vault keys, and baselines cannot operate on another device.
     */
    fun deviceBindingId(context: Context): String {
        val prefs = context.getSharedPreferences(BIND_PREFS, Context.MODE_PRIVATE)
        var seed = prefs.getString(KEY_DEVICE_SEED, "").orEmpty()
        if (seed.length != 64) {
            val raw = ByteArray(32)
            SecureRandom().nextBytes(raw)
            seed = bytesToHex(raw)
            prefs.edit().putString(KEY_DEVICE_SEED, seed).apply()
        }
        return runCatching {
            val sig = signBaseline("SYSTEM-GUARDIAN-DEVICE-BIND-V1:$seed".toByteArray(Charsets.UTF_8))
            "SG-TITAN-${sig.signatureHex.take(12).uppercase()}"
        }.getOrElse {
            "SG-LOCAL-${seed.take(12).uppercase()}"
        }
    }

    fun status(): HardwareKeyStatus {
        return runCatching {
            val sealKey = getOrCreateHmacKey()
            val vaultKey = getOrCreateAesKey()
            val info = inspectKeyInfo(sealKey)
            val strongBox = info?.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
            HardwareKeyStatus(
                sealKeyReady = true,
                vaultKeyReady = vaultKey != null,
                isStrongBoxBacked = strongBox,
                securityLevelLabel = securityLevelToLabel(info?.securityLevel),
            )
        }.getOrElse {
            HardwareKeyStatus(
                sealKeyReady = false,
                vaultKeyReady = false,
                isStrongBoxBacked = false,
                securityLevelLabel = "Programvaru-fallback (${it.javaClass.simpleName})",
            )
        }
    }

    fun signBaseline(payloadBytes: ByteArray): SealSignatureResult {
        val key = getOrCreateHmacKey()
        val info = inspectKeyInfo(key)
        val strongBox = info?.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(key)
        val sig = mac.doFinal(payloadBytes)
        return SealSignatureResult(
            signatureHex = bytesToHex(sig),
            isStrongBoxBacked = strongBox,
            securityLevelLabel = securityLevelToLabel(info?.securityLevel),
        )
    }

    fun verifyBaseline(payloadBytes: ByteArray, expectedHex: String): Boolean {
        val normalized = expectedHex.trim().lowercase()
        if (normalized.length != 64) return false
        return runCatching {
            val key = getOrCreateHmacKey()
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(key)
            val actualHex = bytesToHex(mac.doFinal(payloadBytes))
            MessageDigest.isEqual(
                actualHex.toByteArray(Charsets.US_ASCII),
                normalized.toByteArray(Charsets.US_ASCII),
            )
        }.getOrDefault(false)
    }

    fun encryptSecret(plainText: String): String {
        val key = getOrCreateAesKey() ?: return ""
        return runCatching {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val iv = cipher.iv
            val ct = cipher.doFinal(plainText.toByteArray(Charsets.UTF_8))
            val combined = ByteArray(iv.size + ct.size)
            System.arraycopy(iv, 0, combined, 0, iv.size)
            System.arraycopy(ct, 0, combined, iv.size, ct.size)
            Base64.encodeToString(combined, Base64.NO_WRAP)
        }.getOrDefault("")
    }

    fun decryptSecret(encoded: String): String {
        if (encoded.isBlank()) return ""
        val key = getOrCreateAesKey() ?: return ""
        return runCatching {
            val combined = Base64.decode(encoded, Base64.NO_WRAP)
            if (combined.size <= GCM_IV_BYTES) return ""
            val iv = combined.copyOfRange(0, GCM_IV_BYTES)
            val ct = combined.copyOfRange(GCM_IV_BYTES, combined.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            String(cipher.doFinal(ct), Charsets.UTF_8)
        }.getOrDefault("")
    }

    private fun getOrCreateHmacKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        (ks.getKey(SEAL_KEY_ALIAS, null) as? SecretKey)?.let { return it }

        return try {
            generateHmacKey(strongBox = true)
        } catch (_: StrongBoxUnavailableException) {
            generateHmacKey(strongBox = false)
        } catch (_: Throwable) {
            generateHmacKey(strongBox = false)
        }
    }

    private fun generateHmacKey(strongBox: Boolean): SecretKey {
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            SEAL_KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setIsStrongBoxBacked(strongBox)
            .build()
        gen.init(spec)
        return gen.generateKey()
    }

    private fun getOrCreateAesKey(): SecretKey? {
        return runCatching {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            (ks.getKey(VAULT_KEY_ALIAS, null) as? SecretKey)?.let { return@runCatching it }
            try {
                generateAesKey(strongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                generateAesKey(strongBox = false)
            } catch (_: Throwable) {
                generateAesKey(strongBox = false)
            }
        }.getOrNull()
    }

    private fun generateAesKey(strongBox: Boolean): SecretKey {
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            VAULT_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setIsStrongBoxBacked(strongBox)
            .build()
        gen.init(spec)
        return gen.generateKey()
    }

    private fun inspectKeyInfo(key: SecretKey): KeyInfo? {
        return runCatching {
            val factory = SecretKeyFactory.getInstance(key.algorithm, KEYSTORE_PROVIDER)
            factory.getKeySpec(key, KeyInfo::class.java) as? KeyInfo
        }.getOrNull()
    }

    private fun securityLevelToLabel(level: Int?): String = when (level) {
        KeyProperties.SECURITY_LEVEL_STRONGBOX -> "Titan M3 / StrongBox"
        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "Hårdvaru-TEE (TrustZone)"
        KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "Säker hårdvara"
        KeyProperties.SECURITY_LEVEL_SOFTWARE -> "Programvaru-Keystore"
        else -> "Hårdvaru-Keystore"
    }

    private fun bytesToHex(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = HEX_CHARS[v ushr 4]
            out[i * 2 + 1] = HEX_CHARS[v and 0x0F]
        }
        return String(out)
    }
}
