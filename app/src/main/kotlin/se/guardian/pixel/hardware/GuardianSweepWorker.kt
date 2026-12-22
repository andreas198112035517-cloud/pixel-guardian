package se.guardian.pixel.hardware

import android.content.Context
import android.os.PowerManager
import android.os.Process
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import se.guardian.pixel.honeypot.ForensicEvent
import se.guardian.pixel.honeypot.ForensicRingBuffer
import se.guardian.pixel.integrity.TitanKeystoreSealer
import se.guardian.pixel.integrity.UserSpaceInventory
import java.util.UUID
import java.util.concurrent.TimeUnit

/**
 * Thermal-aware background baseline auditor running strictly at THREAD_PRIORITY_BACKGROUND
 * (deferring cleanly when the SoC is warm or actively gaming).
 */
class GuardianSweepWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    companion object {
        private const val UNIQUE_WORK_NAME = "pixel_guardian_baseline_sweep"

        fun schedulePeriodic(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiresBatteryNotLow(true)
                .build()
            val req = PeriodicWorkRequestBuilder<GuardianSweepWorker>(6, TimeUnit.HOURS)
                .setConstraints(constraints)
                .build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                UNIQUE_WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                req,
            )
        }
    }

    override suspend fun doWork(): Result {
        Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND)

        val powerMgr = applicationContext.getSystemService(PowerManager::class.java)
        val thermal = powerMgr?.currentThermalStatus ?: PowerManager.THERMAL_STATUS_NONE
        if (thermal >= PowerManager.THERMAL_STATUS_MODERATE) {
            return Result.success()
        }

        val sealer = TitanKeystoreSealer()
        val report = UserSpaceInventory.auditAgainstBaseline(applicationContext, sealer)
        val ring = ForensicRingBuffer(applicationContext)

        if (report.baselineSealed && !report.baselineSignatureValid) {
            ring.append(
                ForensicEvent(
                    id = UUID.randomUUID().toString().take(8),
                    timestampIso = java.time.Instant.now().toString(),
                    code = "SG-INT-001",
                    severity = "CRITICAL",
                    message = "Titan-baslinjens HMAC-signatur matchar inte lagrad fil.",
                    targetPath = "inventory_baseline.json",
                ),
            )
        } else if (report.addedPackages.isNotEmpty() || report.modifiedSignerPackages.isNotEmpty()) {
            ring.append(
                ForensicEvent(
                    id = UUID.randomUUID().toString().take(8),
                    timestampIso = java.time.Instant.now().toString(),
                    code = "SG-INV-002",
                    severity = "HIGH",
                    message = "Paketförändring sedan försegling: +${report.addedPackages.size}, ändrade signaturer=${report.modifiedSignerPackages.size}",
                    targetPath = (report.addedPackages + report.modifiedSignerPackages).take(5).joinToString(", "),
                ),
            )
        }
        return Result.success()
    }
}
