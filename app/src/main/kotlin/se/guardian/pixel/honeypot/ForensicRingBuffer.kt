package se.guardian.pixel.honeypot

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream

data class ForensicEvent(
    val id: String,
    val timestampIso: String,
    val code: String,
    val severity: String,
    val message: String,
    val targetPath: String,
    val acknowledged: Boolean = false,
)

/**
 * Bounded 200-entry fsynced JSONL forensic ring buffer stored strictly on-device.
 */
class ForensicRingBuffer(private val context: Context) {

    companion object {
        private const val FILE_NAME = "forensics_ring.jsonl"
        private const val MAX_ENTRIES = 200
    }

    private val lock = Any()

    private fun ringFile(): File = File(context.filesDir, FILE_NAME)

    fun append(event: ForensicEvent) {
        synchronized(lock) {
            val existing = loadLocked().toMutableList()
            existing.add(event)
            val trimmed = if (existing.size > MAX_ENTRIES) {
                existing.takeLast(MAX_ENTRIES)
            } else {
                existing
            }
            writeLocked(trimmed)
        }
    }

    fun listEvents(): List<ForensicEvent> = synchronized(lock) {
        loadLocked().reversed()
    }

    fun acknowledgeAll() {
        synchronized(lock) {
            val updated = loadLocked().map { it.copy(acknowledged = true) }
            writeLocked(updated)
        }
    }

    fun clear() {
        synchronized(lock) {
            writeLocked(emptyList())
        }
    }

    private fun loadLocked(): List<ForensicEvent> {
        val f = ringFile()
        if (!f.isFile) return emptyList()
        return f.readLines(Charsets.UTF_8).mapNotNull { line ->
            val trimmed = line.trim()
            if (trimmed.isEmpty()) return@mapNotNull null
            runCatching {
                val obj = JSONObject(trimmed)
                ForensicEvent(
                    id = obj.getString("id"),
                    timestampIso = obj.getString("ts"),
                    code = obj.getString("code"),
                    severity = obj.getString("severity"),
                    message = obj.getString("message"),
                    targetPath = obj.optString("path", ""),
                    acknowledged = obj.optBoolean("ack", false),
                )
            }.getOrNull()
        }
    }

    private fun writeLocked(events: List<ForensicEvent>) {
        val f = ringFile()
        val tmp = File(f.parentFile, "$FILE_NAME.tmp")
        val content = buildString {
            for (ev in events) {
                val obj = JSONObject()
                obj.put("id", ev.id)
                obj.put("ts", ev.timestampIso)
                obj.put("code", ev.code)
                obj.put("severity", ev.severity)
                obj.put("message", ev.message)
                obj.put("path", ev.targetPath)
                obj.put("ack", ev.acknowledged)
                append(obj.toString())
                append('\n')
            }
        }
        FileOutputStream(tmp).use { fos ->
            fos.write(content.toByteArray(Charsets.UTF_8))
            fos.fd.sync()
        }
        if (!tmp.renameTo(f)) {
            tmp.copyTo(f, overwrite = true)
            tmp.delete()
        }
    }
}
