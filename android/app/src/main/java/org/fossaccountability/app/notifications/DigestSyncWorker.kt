package org.fossaccountability.app.notifications

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import org.fossaccountability.app.data.ControlPlaneStore
import org.fossaccountability.app.data.NtfyClient
import java.util.concurrent.TimeUnit

/**
 * Background WorkManager sync that polls all configured partner ntfy topics (and your own
 * outgoing topic) and raises native Android notifications without requiring ntfy to stay open.
 */
class DigestSyncWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val store = ControlPlaneStore(applicationContext)
        val ntfy = NtfyClient()
        val initialState = store.load()

        if (initialState.feeds.isEmpty()) {
            return Result.success()
        }

        var hadError = false
        for (feed in initialState.feeds) {
            val fetched = ntfy.fetchMessages(feed).getOrNull()
            if (fetched == null) {
                hadError = true
                continue
            }

            val (_, brandNew) = store.mergeFetchedMessages(feed.id, fetched)

            // Only raise push notifications for incoming partner digests (not your own mirror)
            // and skip initial backfill when `lastSeenMessageId == null`.
            if (!feed.isSelf && feed.lastSeenMessageId != null) {
                for (msg in brandNew) {
                    if (msg.isAlert || initialState.notifyOnAllClear) {
                        NotificationHelper.notifyDigest(applicationContext, msg)
                    }
                }
            }
        }

        return if (hadError) Result.retry() else Result.success()
    }

    companion object {
        private const val PERIODIC_WORK_NAME = "fa_digest_periodic_sync"

        fun schedulePeriodic(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()

            val req = PeriodicWorkRequestBuilder<DigestSyncWorker>(15, TimeUnit.MINUTES)
                .setConstraints(constraints)
                .build()

            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                PERIODIC_WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                req,
            )
        }

        fun triggerNow(context: Context) {
            val req = OneTimeWorkRequestBuilder<DigestSyncWorker>().build()
            WorkManager.getInstance(context).enqueue(req)
        }
    }
}
