package org.fossaccountability.app.data

import android.content.Context
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.fossaccountability.app.model.ControlPlaneState
import org.fossaccountability.app.model.DigestMessage
import org.fossaccountability.app.model.PartnerFeed
import java.io.File

/**
 * Local-only app-private state store (`allowBackup="false"` in AndroidManifest).
 * Keeps partner feeds, your outgoing feed cursor, cached digests, and optional LAN/Tailscale
 * daemon connection details strictly on-device.
 */
class ControlPlaneStore(context: Context) {
    private val file = File(context.filesDir, "control_plane_state.json")
    private val json = Json {
        ignoreUnknownKeys = true
        prettyPrint = true
        encodeDefaults = true
    }

    @Synchronized
    fun load(): ControlPlaneState {
        if (!file.exists()) return ControlPlaneState()
        return runCatching {
            json.decodeFromString<ControlPlaneState>(file.readText())
        }.getOrElse { ControlPlaneState() }
    }

    @Synchronized
    fun save(state: ControlPlaneState) {
        val tmp = File(file.parentFile, "${file.name}.tmp")
        tmp.writeText(json.encodeToString(state))
        if (!tmp.renameTo(file)) {
            file.writeText(json.encodeToString(state))
            tmp.delete()
        }
    }

    @Synchronized
    fun upsertFeed(feed: PartnerFeed): ControlPlaneState {
        val current = load()
        val updatedFeeds = if (feed.isSelf) {
            current.feeds.filterNot { it.isSelf || it.id == feed.id } + feed
        } else {
            current.feeds.filterNot { it.id == feed.id } + feed
        }
        val next = current.copy(feeds = updatedFeeds)
        save(next)
        return next
    }

    @Synchronized
    fun removeFeed(feedId: String): ControlPlaneState {
        val current = load()
        val next = current.copy(
            feeds = current.feeds.filterNot { it.id == feedId },
            messages = current.messages.filterNot { it.feedId == feedId },
        )
        save(next)
        return next
    }

    @Synchronized
    fun mergeFetchedMessages(
        feedId: String,
        fetched: List<DigestMessage>,
    ): Pair<ControlPlaneState, List<DigestMessage>> {
        val current = load()
        val existingIds = current.messages.map { it.id }.toSet()
        val brandNew = fetched.filterNot { it.id in existingIds }

        val mergedMessages = (current.messages + brandNew)
            .sortedByDescending { it.timestampEpochSec }
            .take(300)

        val latestId = fetched.maxByOrNull { it.timestampEpochSec }?.id
        val updatedFeeds = current.feeds.map { f ->
            if (f.id == feedId && latestId != null) {
                f.copy(lastSeenMessageId = latestId)
            } else {
                f
            }
        }

        val next = current.copy(feeds = updatedFeeds, messages = mergedMessages)
        save(next)
        return next to brandNew
    }

    @Synchronized
    fun updateDaemonConfig(daemonUrl: String, daemonToken: String): ControlPlaneState {
        val current = load()
        val next = current.copy(
            daemonUrl = daemonUrl.trim().trimEnd('/'),
            daemonToken = daemonToken.trim(),
        )
        save(next)
        return next
    }

    @Synchronized
    fun updateNotifyOnAllClear(enabled: Boolean): ControlPlaneState {
        val current = load()
        val next = current.copy(notifyOnAllClear = enabled)
        save(next)
        return next
    }
}
