package se.guardian.pixel.integrity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BotnetAndIsolationSentinelTest {

    @Test
    fun parseProcNetTcpCatchesPort5555ListeningAndIgnoresClosedSockets() {
        val sampleLines = listOf(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            "   0: 00000000:15B3 00000000:0000 0A 00000000:00000000 00:00000000 00000000  2000        0 12345", // 0x15B3 = 5555 LISTEN
            "   1: 0100007F:0438 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10120        0 23456", // 0x0438 = 1080 LISTEN
            "   2: 0100007F:115C 00000000:0000 07 00000000:00000000 00:00000000 00000000 10120        0 34567", // 0x115C = 4444 CLOSE (07)
        )
        val ports = BotnetAndIsolationSentinel.parseProcNetTcpListeningPorts(sampleLines)
        assertTrue(5555 in ports)
        assertTrue(1080 in ports)
        assertFalse(4444 in ports)
    }

    @Test
    fun detectsChrootAndRootPackages() {
        val found = BotnetAndIsolationSentinel.classifyChrootOrRootPackages(
            listOf("com.android.chrome", "com.termux", "me.weishu.kernelsu", "se.bankid.app"),
        )
        assertEquals(listOf("com.termux", "me.weishu.kernelsu"), found)
    }

    @Test
    fun classifiesExfiltrationCapableUserApps() {
        val apps = listOf(
            PackagePermissionSummary(
                packageName = "com.shady.gallery",
                appLabel = "Shady Gallery",
                isSystemApp = false,
                requestedPermissions = setOf(
                    "android.permission.INTERNET",
                    "android.permission.READ_MEDIA_IMAGES",
                ),
            ),
            PackagePermissionSummary(
                packageName = "com.offline.vault",
                appLabel = "Offline Vault",
                isSystemApp = false,
                requestedPermissions = setOf("android.permission.READ_MEDIA_IMAGES"),
            ),
            PackagePermissionSummary(
                packageName = "com.google.android.apps.photos",
                appLabel = "Photos",
                isSystemApp = true,
                requestedPermissions = setOf(
                    "android.permission.INTERNET",
                    "android.permission.READ_MEDIA_IMAGES",
                ),
            ),
        )
        val flagged = BotnetAndIsolationSentinel.classifyExfiltrationPackages(apps)
        assertEquals(listOf("Shady Gallery (com.shady.gallery)"), flagged)
    }

    @Test
    fun firmwareReleaseKeysValidation() {
        assertTrue(BotnetAndIsolationSentinel.isFirmwareReleaseKeys("release-keys"))
        assertFalse(BotnetAndIsolationSentinel.isFirmwareReleaseKeys("test-keys"))
        assertFalse(BotnetAndIsolationSentinel.isFirmwareReleaseKeys(null))
    }
}
