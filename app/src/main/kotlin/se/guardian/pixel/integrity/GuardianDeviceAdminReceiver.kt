package se.guardian.pixel.integrity

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.os.UserManager

/**
 * Optional Enterprise Device-Owner receiver allowing official policy locks against extra
 * user accounts, guest mode, USB file exfiltration, sideloads, and ADB without root.
 */
class GuardianDeviceAdminReceiver : DeviceAdminReceiver()

object DeviceOwnerHardening {

    const val PROVISION_ADB_COMMAND =
        "adb shell dpm set-device-owner se.guardian.pixel/.integrity.GuardianDeviceAdminReceiver"

    fun adminComponent(context: Context): ComponentName =
        ComponentName(context, GuardianDeviceAdminReceiver::class.java)

    fun isDeviceOwner(context: Context): Boolean {
        val dpm = context.getSystemService(DevicePolicyManager::class.java) ?: return false
        return runCatching { dpm.isDeviceOwnerApp(context.packageName) }.getOrDefault(false)
    }

    fun applyAccountAndChrootLock(context: Context, locked: Boolean): Boolean {
        if (!isDeviceOwner(context)) return false
        val dpm = context.getSystemService(DevicePolicyManager::class.java) ?: return false
        val admin = adminComponent(context)
        return runCatching {
            val keys = listOf(
                UserManager.DISALLOW_ADD_USER,
                UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES,
                UserManager.DISALLOW_DEBUGGING_FEATURES,
            )
            for (k in keys) {
                if (locked) dpm.addUserRestriction(admin, k) else dpm.clearUserRestriction(admin, k)
            }
            true
        }.getOrDefault(false)
    }

    fun applyUsbExfiltrationLock(context: Context, locked: Boolean): Boolean {
        if (!isDeviceOwner(context)) return false
        val dpm = context.getSystemService(DevicePolicyManager::class.java) ?: return false
        val admin = adminComponent(context)
        return runCatching {
            val keys = listOf(
                UserManager.DISALLOW_USB_FILE_TRANSFER,
                UserManager.DISALLOW_MOUNT_PHYSICAL_MEDIA,
            )
            for (k in keys) {
                if (locked) dpm.addUserRestriction(admin, k) else dpm.clearUserRestriction(admin, k)
            }
            true
        }.getOrDefault(false)
    }
}
