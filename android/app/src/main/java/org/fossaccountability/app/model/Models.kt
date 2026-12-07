package org.fossaccountability.app.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class PartnerFeed(
    val id: String,
    val name: String,
    val serverUrl: String = "https://ntfy.sh",
    val topic: String,
    val token: String = "",
    val e2eeKey: String = "",
    val isSelf: Boolean = false,
    val lastSeenMessageId: String? = null,
) {
    val isEncrypted: Boolean
        get() = e2eeKey.isNotBlank()

    fun subscribeUrl(): String {
        val base = serverUrl.trim().trimEnd('/')
        val cleanTopic = topic.trim().trimStart('/')
        return "$base/$cleanTopic"
    }
}

@Serializable
data class StructuredConfigChange(
    val at: String = "",
    val summary: String = "",
)

@Serializable
data class StructuredFlaggedItem(
    val domain: String = "",
    val category: String = "",
    val action: String = "",
    val count: Int = 1,
    @SerialName("max_confidence") val maxConfidence: Float = 0f,
)

/**
 * Mirrors Rust `StructuredPayloadV1` (`foss-accountability.digest.v1`).
 * Drives clean, scannable UI cards and native notifications without raw Markdown blobs.
 */
@Serializable
data class StructuredDigestPayload(
    val schema: String = "",
    val kind: String = "digest",
    @SerialName("generated_at") val generatedAt: String = "",
    @SerialName("window_hours") val windowHours: Int = 24,
    val status: String = "all_clear",
    @SerialName("daemon_heartbeats") val daemonHeartbeats: Long = 0,
    @SerialName("extension_heartbeats") val extensionHeartbeats: Long = 0,
    @SerialName("daemon_starts") val daemonStarts: Int = 0,
    @SerialName("daemon_stops") val daemonStops: Int = 0,
    @SerialName("pending_snippets_remaining") val pendingSnippetsRemaining: Long = 0,
    @SerialName("config_changes") val configChanges: List<StructuredConfigChange> = emptyList(),
    val flagged: List<StructuredFlaggedItem> = emptyList(),
    val note: String? = null,
) {
    val isReviewNeeded: Boolean
        get() = status == "review" || flagged.isNotEmpty() || configChanges.isNotEmpty()

    val isTestPing: Boolean
        get() = kind == "test_ping"

    fun compactSummaryLine(): String {
        if (isTestPing) {
            return note?.takeIf { it.isNotBlank() } ?: "Encrypted connection verified"
        }
        val reviewCount = flagged.size + configChanges.size
        return if (reviewCount == 0) {
            "All clear (${windowHours}h) • $daemonHeartbeats daemon • $extensionHeartbeats browser"
        } else {
            val parts = mutableListOf<String>()
            if (flagged.isNotEmpty()) {
                parts += "${flagged.size} flagged domain${if (flagged.size == 1) "" else "s"}"
            }
            if (configChanges.isNotEmpty()) {
                parts += "${configChanges.size} policy change${if (configChanges.size == 1) "" else "s"}"
            }
            parts.joinToString(" • ") + " (${windowHours}h)"
        }
    }
}

@Serializable
data class DigestMessage(
    val id: String,
    val feedId: String,
    val feedName: String,
    val isSelf: Boolean,
    val timestampEpochSec: Long,
    val title: String,
    val body: String,
    val priority: Int = 3,
    val isAlert: Boolean = false,
    val wasEncrypted: Boolean = false,
    val decryptionFailed: Boolean = false,
    val structured: StructuredDigestPayload? = null,
)

@Serializable
data class ControlPlaneState(
    val feeds: List<PartnerFeed> = emptyList(),
    val messages: List<DigestMessage> = emptyList(),
    val daemonUrl: String = "",
    val daemonToken: String = "",
    val notifyOnAllClear: Boolean = true,
)

// Mirrors `crates/daemon/src/ipc.rs` JSON responses for live Linux / Pi-hole daemon visibility.
@Serializable
data class DaemonMetricsSnapshot(
    @SerialName("dns_queries_total") val dnsQueriesTotal: Long = 0,
    @SerialName("dns_queries_blocked") val dnsQueriesBlocked: Long = 0,
    @SerialName("dns_queries_excluded") val dnsQueriesExcluded: Long = 0,
    @SerialName("page_events_total") val pageEventsTotal: Long = 0,
    @SerialName("page_events_queued") val pageEventsQueued: Long = 0,
    @SerialName("page_events_excluded") val pageEventsExcluded: Long = 0,
)

@Serializable
data class DaemonStorageStats(
    @SerialName("pending_snippets") val pendingSnippets: Long = 0,
    @SerialName("total_events") val totalEvents: Long = 0,
    @SerialName("last_daemon_heartbeat") val lastDaemonHeartbeat: String? = null,
    @SerialName("last_extension_heartbeat") val lastExtensionHeartbeat: String? = null,
)

@Serializable
data class DaemonStatusSnapshot(
    @SerialName("uptime_secs") val uptimeSecs: Long = 0,
    @SerialName("dns_listen") val dnsListen: String = "",
    @SerialName("excluded_domains_count") val excludedDomainsCount: Int = 0,
    @SerialName("blocked_domains_count") val blockedDomainsCount: Int = 0,
    val classifier: String = "",
    val metrics: DaemonMetricsSnapshot = DaemonMetricsSnapshot(),
    val storage: DaemonStorageStats = DaemonStorageStats(),
)

@Serializable
data class DaemonStoredEvent(
    val id: Long = 0,
    @SerialName("created_at") val createdAt: String = "",
    val source: String = "",
    @SerialName("event_type") val eventType: String = "",
    val domain: String? = null,
    val category: String = "",
    val confidence: Float = 0f,
    val action: String = "",
    val summary: String = "",
)

@Serializable
data class DaemonRecentEventsResponse(
    @SerialName("pending_snippets") val pendingSnippets: Long = 0,
    val events: List<DaemonStoredEvent> = emptyList(),
)

@Serializable
data class DaemonDrainStats(
    val processed: Int = 0,
    val flagged: Int = 0,
    val dismissed: Int = 0,
)
