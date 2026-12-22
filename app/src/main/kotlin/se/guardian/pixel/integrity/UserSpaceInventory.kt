package se.guardian.pixel.integrity

import android.app.KeyguardManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.provider.Settings
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

data class InstalledPackageAudit(
    val packageName: String,
    val appLabel: String,
    val isSystemApp: Boolean,
    val installerPackage: String?,
    val isSideloaded: Boolean,
    val signerSha256Short: String,
    val sensitivePermissions: List<String>,
)

data class DeviceSecurityPosture(
    val deviceSecureLockscreen: Boolean,
    val adbEnabled: Boolean,
    val developerOptionsEnabled: Boolean,
    val activeAccessibilityServices: List<String>,
    val activeNotificationListeners: List<String>,
)

data class BaselineAuditReport(
    val totalPackages: Int,
    val userPackages: Int,
    val sideloadedApps: List<InstalledPackageAudit>,
    val highRiskApps: List<InstalledPackageAudit>,
    val posture: DeviceSecurityPosture,
    val hardwareStatus: HardwareKeyStatus,
    val baselineSealed: Boolean,
    val baselineTimestampIso: String?,
    val baselineSignatureValid: Boolean,
    val addedPackages: List<String>,
    val removedPackages: List<String>,
    val modifiedSignerPackages: List<String>,
)

/**
 * User-space Android package, certificate, sideload, permission, and lockscreen posture auditor
 * with Titan M3 StrongBox baseline sealing.
 */
object UserSpaceInventory {

    private const val BASELINE_JSON_FILE = "inventory_baseline.json"
    private const val BASELINE_SIG_FILE = "inventory_baseline.sig"
    private val HEX_CHARS = "0123456789abcdef".toCharArray()

    private val SENSITIVE_PERMISSIONS = listOf(
        "android.permission.BIND_ACCESSIBILITY_SERVICE" to "Accessibility",
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" to "Notisavlyssning",
        "android.permission.BIND_DEVICE_ADMIN" to "Device Admin",
        "android.permission.SYSTEM_ALERT_WINDOW" to "Överlagring (Overlay)",
        "android.permission.REQUEST_INSTALL_PACKAGES" to "APK-installation",
    )

    private val TRUSTED_STORES = setOf(
        "com.android.vending",
        "com.google.android.packageinstaller",
    )

    fun scanInstalledPackages(context: Context): List<InstalledPackageAudit> {
        val pm = context.packageManager
        val flags = (PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_PERMISSIONS).toLong()
        val packages: List<PackageInfo> = runCatching {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags))
        }.getOrDefault(emptyList())

        return packages.map { pkg ->
            val appInfo = pkg.applicationInfo
            val isSys = appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val installer = runCatching {
                pm.getInstallSourceInfo(pkg.packageName).installingPackageName
            }.getOrNull()
            val isSideloaded = !isSys && (installer == null || installer !in TRUSTED_STORES) &&
                pkg.packageName != context.packageName

            val signerBytes = pkg.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
                ?: pkg.signingInfo?.signingCertificateHistory?.firstOrNull()?.toByteArray()
            val signerShort = if (signerBytes != null) {
                sha256Hex(signerBytes).take(16)
            } else {
                "unsigned"
            }

            val reqPerms = pkg.requestedPermissions?.toSet() ?: emptySet()
            val flaggedPerms = SENSITIVE_PERMISSIONS.mapNotNull { (perm, label) ->
                if (perm in reqPerms) label else null
            }

            val label = runCatching {
                appInfo?.loadLabel(pm)?.toString().orEmpty()
            }.getOrDefault("").ifEmpty { pkg.packageName }

            InstalledPackageAudit(
                packageName = pkg.packageName,
                appLabel = label,
                isSystemApp = isSys,
                installerPackage = installer,
                isSideloaded = isSideloaded,
                signerSha256Short = signerShort,
                sensitivePermissions = flaggedPerms,
            )
        }.sortedBy { it.packageName }
    }

    fun inspectDevicePosture(context: Context): DeviceSecurityPosture {
        val km = context.getSystemService(KeyguardManager::class.java)
        val secureLock = km?.isDeviceSecure == true
        val cr = context.contentResolver
        val adb = runCatching { Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1 }.getOrDefault(false)
        val dev = runCatching { Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1 }.getOrDefault(false)
        val a11yRaw = runCatching {
            Settings.Secure.getString(cr, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES).orEmpty()
        }.getOrDefault("")
        val notifRaw = runCatching {
            Settings.Secure.getString(cr, "enabled_notification_listeners").orEmpty()
        }.getOrDefault("")

        return DeviceSecurityPosture(
            deviceSecureLockscreen = secureLock,
            adbEnabled = adb,
            developerOptionsEnabled = dev,
            activeAccessibilityServices = a11yRaw.split(':').map { it.trim() }.filter { it.isNotEmpty() },
            activeNotificationListeners = notifRaw.split(':').map { it.trim() }.filter { it.isNotEmpty() },
        )
    }

    fun buildCanonicalBaselineJson(
        packages: List<InstalledPackageAudit>,
        posture: DeviceSecurityPosture,
        sealedAtIso: String,
    ): String {
        val root = JSONObject()
        root.put("schema", "pixel-guardian-baseline-v1")
        root.put("sealed_at", sealedAtIso)
        root.put("device_secure_lockscreen", posture.deviceSecureLockscreen)
        root.put("adb_enabled", posture.adbEnabled)
        val pkgArr = JSONArray()
        for (p in packages.sortedBy { it.packageName }) {
            val obj = JSONObject()
            obj.put("pkg", p.packageName)
            obj.put("sys", p.isSystemApp)
            obj.put("signer", p.signerSha256Short)
            obj.put("sideload", p.isSideloaded)
            pkgArr.put(obj)
        }
        root.put("packages", pkgArr)
        return root.toString()
    }

    fun sealBaseline(context: Context, sealer: TitanKeystoreSealer): BaselineAuditReport {
        val packages = scanInstalledPackages(context)
        val posture = inspectDevicePosture(context)
        val iso = java.time.Instant.now().toString()
        val json = buildCanonicalBaselineJson(packages, posture, iso)
        val payloadBytes = json.toByteArray(Charsets.UTF_8)
        val sig = sealer.signBaseline(payloadBytes)

        File(context.filesDir, BASELINE_JSON_FILE).writeText(json, Charsets.UTF_8)
        File(context.filesDir, BASELINE_SIG_FILE).writeText(sig.signatureHex, Charsets.UTF_8)

        return auditAgainstBaseline(context, sealer)
    }

    fun auditAgainstBaseline(context: Context, sealer: TitanKeystoreSealer): BaselineAuditReport {
        val packages = scanInstalledPackages(context)
        val posture = inspectDevicePosture(context)
        val hw = sealer.status()

        val jsonFile = File(context.filesDir, BASELINE_JSON_FILE)
        val sigFile = File(context.filesDir, BASELINE_SIG_FILE)

        var sealed = false
        var sigValid = false
        var sealedAtIso: String? = null
        val added = mutableListOf<String>()
        val removed = mutableListOf<String>()
        val modified = mutableListOf<String>()

        if (jsonFile.isFile && sigFile.isFile) {
            sealed = true
            val baselineBytes = jsonFile.readBytes()
            val expectedHex = sigFile.readText(Charsets.UTF_8).trim()
            sigValid = sealer.verifyBaseline(baselineBytes, expectedHex)

            runCatching {
                val root = JSONObject(String(baselineBytes, Charsets.UTF_8))
                sealedAtIso = root.optString("sealed_at").ifEmpty { null }
                val baseArr = root.optJSONArray("packages") ?: JSONArray()
                val baseMap = HashMap<String, String>(baseArr.length())
                for (i in 0 until baseArr.length()) {
                    val item = baseArr.getJSONObject(i)
                    baseMap[item.getString("pkg")] = item.getString("signer")
                }
                val currentMap = packages.associate { it.packageName to it.signerSha256Short }
                for ((pkg, signer) in currentMap) {
                    val oldSigner = baseMap[pkg]
                    if (oldSigner == null) {
                        added.add(pkg)
                    } else if (oldSigner != signer) {
                        modified.add(pkg)
                    }
                }
                for (oldPkg in baseMap.keys) {
                    if (oldPkg !in currentMap) {
                        removed.add(oldPkg)
                    }
                }
            }
        }

        val userApps = packages.filter { !it.isSystemApp }
        val sideloaded = userApps.filter { it.isSideloaded }
        val highRisk = userApps.filter { it.sensitivePermissions.isNotEmpty() }

        return BaselineAuditReport(
            totalPackages = packages.size,
            userPackages = userApps.size,
            sideloadedApps = sideloaded,
            highRiskApps = highRisk,
            posture = posture,
            hardwareStatus = hw,
            baselineSealed = sealed,
            baselineTimestampIso = sealedAtIso,
            baselineSignatureValid = sigValid,
            addedPackages = added.sorted(),
            removedPackages = removed.sorted(),
            modifiedSignerPackages = modified.sorted(),
        )
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val out = CharArray(digest.size * 2)
        for (i in digest.indices) {
            val v = digest[i].toInt() and 0xFF
            out[i * 2] = HEX_CHARS[v ushr 4]
            out[i * 2 + 1] = HEX_CHARS[v and 0x0F]
        }
        return String(out)
    }
}
