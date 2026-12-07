package org.fossaccountability.app.notifications

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import org.fossaccountability.app.MainActivity
import org.fossaccountability.app.model.DigestMessage

object NotificationHelper {
    const val CHANNEL_ALERTS = "fa_accountability_alerts"
    const val CHANNEL_CHECKINS = "fa_accountability_checkins"

    fun ensureChannels(context: Context) {
        val mgr = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        val alertChannel = NotificationChannel(
            CHANNEL_ALERTS,
            "Accountability Alerts",
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = "Flagged activity or policy/Pi-hole tamper alerts from accountability partners"
        }

        val checkinChannel = NotificationChannel(
            CHANNEL_CHECKINS,
            "All-Clear Check-ins",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Quiet periodic all-clear summaries from accountability partners"
        }

        mgr.createNotificationChannel(alertChannel)
        mgr.createNotificationChannel(checkinChannel)
    }

    fun hasNotificationPermission(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return true
        return ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
    }

    fun notifyDigest(context: Context, msg: DigestMessage) {
        if (!hasNotificationPermission(context)) return
        ensureChannels(context)

        val channelId = if (msg.isAlert) CHANNEL_ALERTS else CHANNEL_CHECKINS
        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            context,
            msg.id.hashCode(),
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val (shortLine, expandedText) = formatNotificationCopy(msg)

        val notification = NotificationCompat.Builder(context, channelId)
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle("${msg.feedName} • ${msg.title}")
            .setContentText(shortLine)
            .setStyle(NotificationCompat.BigTextStyle().bigText(expandedText))
            .setPriority(
                if (msg.isAlert) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_LOW,
            )
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .build()

        NotificationManagerCompat.from(context).notify(msg.id.hashCode(), notification)
    }

    internal fun formatNotificationCopy(msg: DigestMessage): Pair<String, String> {
        val structured = msg.structured
        if (structured != null) {
            if (structured.isTestPing) {
                val text = if (msg.wasEncrypted) {
                    "End-to-end encrypted channel verified."
                } else {
                    "Connection verified."
                }
                return text to text
            }

            if (!structured.isReviewNeeded) {
                val line =
                    "${structured.daemonHeartbeats} daemon • ${structured.extensionHeartbeats} browser check-ins • 0 flags"
                return line to line
            }

            val bullets = mutableListOf<String>()
            for (item in structured.flagged.take(5)) {
                val countSuffix = if (item.count > 1) ", ${item.count}×" else ""
                bullets += "• ${item.domain} (${item.category}$countSuffix)"
            }
            if (structured.flagged.size > 5) {
                bullets += "• +${structured.flagged.size - 5} more flagged domain(s)"
            }
            for (change in structured.configChanges.take(3)) {
                bullets += "• Policy: ${change.summary}"
            }
            val shortLine = structured.compactSummaryLine()
            return shortLine to bullets.joinToString("\n")
        }

        val clean = msg.body
            .replace("# ", "")
            .replace("## ", "")
            .replace("**", "")
            .trim()
        val firstLine = clean.lineSequence().firstOrNull().orEmpty()
        return firstLine to clean
    }
}
