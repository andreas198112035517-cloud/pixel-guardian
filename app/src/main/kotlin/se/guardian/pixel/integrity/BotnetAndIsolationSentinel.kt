package se.guardian.pixel.integrity

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.UserManager
import java.io.File

data class PackagePermissionSummary(
    val packageName: String,
    val appLabel: String,
    val isSystemApp: Boolean,
    val requestedPermissions: Set<String>,
)

data class BotnetIsolationReport(
    val firmwareReleaseKeys: Boolean,
    val buildTags: String,
    val verifiedBootState: String,
    val bootloaderLocked: Boolean?,
    val adbTcpPort: String,
    val adbTcpExposed: Boolean,
    val isPrimarySystemUser: Boolean,
    val profileCount: Int,
    val disallowAddUser: Boolean,
    val disallowUsbTransfer: Boolean,
    val disallowDebugging: Boolean,
    val suBinariesFound: List<String>,
    val chrootOrRootPackages: List<String>,
    val procNetReadable: Boolean,
    val suspiciousListeningPorts: List<Pair<Int, String>>,
    val exfiltrationCapableApps: List<String>,
) {
    val cleanVerdict: Boolean
        get() = firmwareReleaseKeys &&
            !adbTcpExposed &&
            profileCount <= 1 &&
            suBinariesFound.isEmpty() &&
            chrootOrRootPackages.isEmpty() &&
            suspiciousListeningPorts.isEmpty()
}

/**
 * Guards against Android botnet backdoors (ADB-over-TCP :5555, rogue proxies, test-keys),
 * unauthorized chroot/root environments, secondary accounts, and silent user-space exfiltration.
 */
object BotnetAndIsolationSentinel {

    val SUSPICIOUS_BACKDOOR_PORTS: Map<Int, String> = mapOf(
        5555 to "ADB-over-TCP nätverksbakdörr",
        4444 to "Reverse-shell / Metasploit-port",
        1080 to "Öppen SOCKS-proxy (botnätsnod)",
        9050 to "Oväntad Tor SOCKS-tjänst",
        1337 to "Obehörig fjärrskalport",
    )

    val CHROOT_AND_ROOT_PACKAGES: Set<String> = setOf(
        "com.termux",
        "tech.ula",
        "exa.lnx.a",
        "com.offsec.nethunter",
        "me.weishu.kernelsu",
        "com.topjohnwu.magisk",
        "bmax.apatch",
        "io.github.vvb2060.magisk",
        "ru.meefik.linuxdeploy",
    )

    private val SU_CANDIDATE_PATHS = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/vendor/bin/su",
        "/apex/com.android.runtime/bin/su",
    )

    private val USER_MEDIA_READ_PERMS = setOf(
        "android.permission.READ_MEDIA_IMAGES",
        "android.permission.READ_MEDIA_VIDEO",
        "android.permission.READ_MEDIA_AUDIO",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.MANAGE_EXTERNAL_STORAGE",
    )

    /** Parse `/proc/net/tcp` or `/proc/net/tcp6` lines and return ports in TCP_LISTEN (`0A`). */
    fun parseProcNetTcpListeningPorts(lines: List<String>): Set<Int> {
        val ports = linkedSetOf<Int>()
        for (raw in lines) {
            val cols = raw.trim().split(Regex("\\s+"))
            if (cols.size < 4 || cols[0] == "sl") continue
            val stateHex = cols[3].uppercase()
            if (stateHex != "0A") continue // 0A == TCP_LISTEN
            val portHex = cols[1].substringAfter(':', "")
            val port = portHex.toIntOrNull(16) ?: continue
            if (port in 1..65535) ports.add(port)
        }
        return ports
    }

    fun isFirmwareReleaseKeys(tags: String?): Boolean =
        (tags ?: "").split(',').any { it.trim() == "release-keys" }

    fun classifyChrootOrRootPackages(packageNames: Iterable<String>): List<String> =
        packageNames.filter { it.lowercase() in CHROOT_AND_ROOT_PACKAGES }.sorted()

    fun classifyExfiltrationPackages(packages: Iterable<PackagePermissionSummary>): List<String> {
        return packages.filter { pkg ->
            !pkg.isSystemApp &&
                "android.permission.INTERNET" in pkg.requestedPermissions &&
                pkg.requestedPermissions.any { it in USER_MEDIA_READ_PERMS }
        }.map { "${it.appLabel} (${it.packageName})" }.sorted()
    }

    fun audit(context: Context): BotnetIsolationReport {
        val tags = Build.TAGS ?: "unknown"
        val releaseKeys = isFirmwareReleaseKeys(tags)
        val verifiedBoot = readGetProp("ro.boot.verifiedbootstate").ifEmpty { "okänd (SELinux)" }
        val flashLockedRaw = readGetProp("ro.boot.flash.locked")
        val flashLocked = when (flashLockedRaw) {
            "1" -> true
            "0" -> false
            else -> null
        }
        val adbTcpPort = readGetProp("service.adb.tcp.port")
        val adbTcpPortNum = adbTcpPort.toIntOrNull()
        val adbTcpExposed = adbTcpPortNum != null && adbTcpPortNum > 0

        val um = context.getSystemService(UserManager::class.java)
        val isSysUser = um?.isSystemUser ?: true
        val profileCount = runCatching { um?.userProfiles?.size ?: 1 }.getOrDefault(1)
        val disallowAddUser = um?.hasUserRestriction(UserManager.DISALLOW_ADD_USER) == true
        val disallowUsb = um?.hasUserRestriction(UserManager.DISALLOW_USB_FILE_TRANSFER) == true
        val disallowDebug = um?.hasUserRestriction(UserManager.DISALLOW_DEBUGGING_FEATURES) == true

        val suFound = SU_CANDIDATE_PATHS.filter { runCatching { File(it).exists() }.getOrDefault(false) }

        val pm = context.packageManager
        val flags = PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong())
        val installed = runCatching { pm.getInstalledPackages(flags) }.getOrDefault(emptyList())
        val pkgNames = installed.map { it.packageName }
        val chrootFound = classifyChrootOrRootPackages(pkgNames)

        val permSummaries = installed.map { p ->
            val appInfo = p.applicationInfo
            val isSys = appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val label = runCatching { appInfo?.loadLabel(pm)?.toString().orEmpty() }
                .getOrDefault("").ifEmpty { p.packageName }
            PackagePermissionSummary(
                packageName = p.packageName,
                appLabel = label,
                isSystemApp = isSys,
                requestedPermissions = p.requestedPermissions?.toSet() ?: emptySet(),
            )
        }
        val exfilApps = classifyExfiltrationPackages(permSummaries)

        var procReadable = false
        val listeningPorts = linkedSetOf<Int>()
        for (procPath in listOf("/proc/net/tcp", "/proc/net/tcp6")) {
            runCatching {
                val f = File(procPath)
                if (f.canRead()) {
                    procReadable = true
                    listeningPorts.addAll(parseProcNetTcpListeningPorts(f.readLines()))
                }
            }
        }
        val suspiciousPorts = listeningPorts.mapNotNull { port ->
            SUSPICIOUS_BACKDOOR_PORTS[port]?.let { desc -> port to desc }
        }.sortedBy { it.first }

        return BotnetIsolationReport(
            firmwareReleaseKeys = releaseKeys,
            buildTags = tags,
            verifiedBootState = verifiedBoot,
            bootloaderLocked = flashLocked,
            adbTcpPort = adbTcpPort.ifEmpty { "avstängd" },
            adbTcpExposed = adbTcpExposed,
            isPrimarySystemUser = isSysUser,
            profileCount = profileCount,
            disallowAddUser = disallowAddUser,
            disallowUsbTransfer = disallowUsb,
            disallowDebugging = disallowDebug,
            suBinariesFound = suFound,
            chrootOrRootPackages = chrootFound,
            procNetReadable = procReadable,
            suspiciousListeningPorts = suspiciousPorts,
            exfiltrationCapableApps = exfilApps,
        )
    }

    private fun readGetProp(key: String): String {
        return runCatching {
            val proc = ProcessBuilder("getprop", key).redirectErrorStream(true).start()
            proc.inputStream.bufferedReader().readText().trim()
        }.getOrDefault("")
    }
}
