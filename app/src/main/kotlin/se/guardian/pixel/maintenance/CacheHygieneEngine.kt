package se.guardian.pixel.maintenance

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Environment
import android.os.StatFs
import android.os.storage.StorageManager
import android.provider.Settings
import java.io.File

data class CacheCleanReport(
    val bytesFreed: Long,
    val filesRemoved: Int,
    val clipboardCleared: Boolean,
    val freeStorageGib: Double,
    val totalStorageGib: Double,
)

/**
 * 1-tap privacy & cache hygiene: cleans app/code/external caches, wipes clipboard
 * to prevent background clipboard sniffing, and launches Android's hidden system-wide
 * StorageManager cache purger across all installed apps.
 */
object CacheHygieneEngine {

    fun cleanCachesAndClipboard(context: Context, scrubClipboard: Boolean = true): CacheCleanReport {
        val targets = listOfNotNull(
            context.cacheDir,
            context.codeCacheDir,
            context.externalCacheDir,
        )
        var bytes = 0L
        var files = 0
        for (dir in targets) {
            val (b, f) = purgeDirectoryContents(dir)
            bytes += b
            files += f
        }

        var clipCleared = false
        if (scrubClipboard) {
            clipCleared = runCatching {
                val cm = context.getSystemService(ClipboardManager::class.java)
                cm?.clearPrimaryClip()
                true
            }.getOrDefault(false)
        }

        val stat = runCatching { StatFs(Environment.getDataDirectory().path) }.getOrNull()
        val freeGib = stat?.let { it.availableBytes.toDouble() / (1024.0 * 1024.0 * 1024.0) } ?: 0.0
        val totalGib = stat?.let { it.totalBytes.toDouble() / (1024.0 * 1024.0 * 1024.0) } ?: 0.0

        return CacheCleanReport(
            bytesFreed = bytes,
            filesRemoved = files,
            clipboardCleared = clipCleared,
            freeStorageGib = freeGib,
            totalStorageGib = totalGib,
        )
    }

    fun launchSystemHiddenCachePurge(context: Context): Boolean {
        val pm = context.packageManager
        val actions = listOf(
            StorageManager.ACTION_CLEAR_APP_CACHE,
            StorageManager.ACTION_MANAGE_STORAGE,
            Settings.ACTION_INTERNAL_STORAGE_SETTINGS,
        )
        for (action in actions) {
            val intent = Intent(action).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (pm.resolveActivity(intent, 0) != null) {
                val launched = runCatching {
                    context.startActivity(intent)
                    true
                }.getOrDefault(false)
                if (launched) return true
            }
        }
        return false
    }

    private fun purgeDirectoryContents(dir: File): Pair<Long, Int> {
        if (!dir.exists()) return 0L to 0
        var bytes = 0L
        var count = 0
        val children = dir.listFiles() ?: return 0L to 0
        for (child in children) {
            if (child.isDirectory) {
                val (subB, subC) = purgeDirectoryContents(child)
                bytes += subB
                count += subC
                child.delete()
            } else {
                val len = child.length()
                if (child.delete()) {
                    bytes += len
                    count++
                }
            }
        }
        return bytes to count
    }
}
