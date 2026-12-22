package se.guardian.pixel.honeypot

import android.content.Context
import android.os.Environment
import android.os.FileObserver
import android.os.SystemClock
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.File
import java.util.UUID

data class HoneypotState(
    val active: Boolean = false,
    val canaryDirPath: String = "",
    val decoyFiles: List<String> = emptyList(),
    val unacknowledgedAlerts: Int = 0,
    val recentEvents: List<ForensicEvent> = emptyList(),
)

/**
 * Play-policy-safe inotify (FileObserver) canary decoy watcher inside the app's scoped
 * Documents/guardian_canary folder with self-healing and zero MANAGE_EXTERNAL_STORAGE.
 */
class UserSpaceDecoyWatcher(private val context: Context) {

    companion object {
        private val CANARY_PAYLOADS = mapOf(
            "vault_recovery_canary.txt" to
                "# PIXEL-GUARDIAN-CANARY (Ej riktig återställningsnyckel)\n" +
                "# Ändring eller radering av denna lockfil utlöser SG-HPT-010.\n" +
                "CANARY_ID=PG-DECOY-VAULT-01\n",
            "seed_backup_canary.txt" to
                "# PIXEL-GUARDIAN-CANARY (Ej riktig plånboksfras)\n" +
                "# Lockfil för att fånga obehörig filåtkomst i användarutrymmet.\n" +
                "CANARY_ID=PG-DECOY-SEED-02\n",
        )
    }

    private val ringBuffer = ForensicRingBuffer(context)
    private var observer: FileObserver? = null

    @Volatile
    private var suppressEventsUntilElapsedMs: Long = 0L

    private val _state = MutableStateFlow(HoneypotState())
    val state: StateFlow<HoneypotState> = _state.asStateFlow()

    fun canaryDirectory(): File {
        val base = context.getExternalFilesDir(Environment.DIRECTORY_DOCUMENTS) ?: context.filesDir
        return File(base, "guardian_canary")
    }

    fun startWatching() {
        val dir = canaryDirectory()
        if (!dir.exists()) dir.mkdirs()
        ensureDecoys(dir)

        observer?.stopWatching()
        val mask = FileObserver.MODIFY or
            FileObserver.DELETE or
            FileObserver.DELETE_SELF or
            FileObserver.MOVED_FROM or
            FileObserver.ATTRIB

        val obs = object : FileObserver(dir, mask) {
            override fun onEvent(event: Int, path: String?) {
                if (SystemClock.elapsedRealtime() < suppressEventsUntilElapsedMs) return
                val name = path ?: return
                if (name !in CANARY_PAYLOADS.keys) return
                val kind = when {
                    (event and DELETE) != 0 || (event and MOVED_FROM) != 0 -> "raderad/flyttad"
                    (event and MODIFY) != 0 -> "modifierad"
                    (event and ATTRIB) != 0 -> "attribut ändrade"
                    else -> "åtkomst"
                }
                val target = File(dir, name)
                ensureDecoys(dir)
                ringBuffer.append(
                    ForensicEvent(
                        id = UUID.randomUUID().toString().take(8),
                        timestampIso = java.time.Instant.now().toString(),
                        code = "SG-HPT-010",
                        severity = "CRITICAL",
                        message = "Lockfil $name blev $kind och självläktes direkt.",
                        targetPath = target.absolutePath,
                    ),
                )
                refreshState(active = true)
            }
        }
        obs.startWatching()
        observer = obs
        refreshState(active = true)
    }

    fun stopWatching() {
        observer?.stopWatching()
        observer = null
        refreshState(active = false)
    }

    /** Safely simulate tampering on a canary file to prove FileObserver + auto-heal + ring work. */
    fun triggerSelfTest() {
        if (observer == null) startWatching()
        val dir = canaryDirectory()
        val target = File(dir, "vault_recovery_canary.txt")
        suppressEventsUntilElapsedMs = 0L
        target.appendText("# SELF-TEST ${System.currentTimeMillis()}\n", Charsets.UTF_8)
        // Also ensure deterministic refresh immediately in case OS coalesces rapid events
        refreshState(active = observer != null)
    }

    fun acknowledgeAll() {
        ringBuffer.acknowledgeAll()
        refreshState(active = observer != null)
    }

    fun refreshState(active: Boolean = observer != null) {
        val dir = canaryDirectory()
        val events = ringBuffer.listEvents()
        _state.value = HoneypotState(
            active = active,
            canaryDirPath = dir.absolutePath,
            decoyFiles = CANARY_PAYLOADS.keys.sorted(),
            unacknowledgedAlerts = events.count { !it.acknowledged },
            recentEvents = events.take(25),
        )
    }

    private fun ensureDecoys(dir: File) {
        suppressEventsUntilElapsedMs = SystemClock.elapsedRealtime() + 450L
        for ((name, payload) in CANARY_PAYLOADS) {
            val file = File(dir, name)
            val needsHeal = !file.isFile || runCatching { file.readText(Charsets.UTF_8) }.getOrNull() != payload
            if (needsHeal) {
                runCatching { file.writeText(payload, Charsets.UTF_8) }
            }
        }
    }
}
