package org.fossaccountability.app.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.fossaccountability.app.data.ControlPlaneStore
import org.fossaccountability.app.data.DaemonClient
import org.fossaccountability.app.data.NtfyClient
import org.fossaccountability.app.model.ControlPlaneState
import org.fossaccountability.app.model.DaemonRecentEventsResponse
import org.fossaccountability.app.model.DaemonStatusSnapshot
import org.fossaccountability.app.model.PartnerFeed
import org.fossaccountability.app.notifications.NotificationHelper
import java.util.UUID

data class ControlPlaneUiState(
    val storeState: ControlPlaneState = ControlPlaneState(),
    val isRefreshing: Boolean = false,
    val bannerMessage: String? = null,
    val daemonStatus: DaemonStatusSnapshot? = null,
    val daemonRecent: DaemonRecentEventsResponse? = null,
    val daemonError: String? = null,
)

class ControlPlaneViewModel(app: Application) : AndroidViewModel(app) {
    private val store = ControlPlaneStore(app)
    private val ntfy = NtfyClient()
    private val daemon = DaemonClient()

    private val _uiState = MutableStateFlow(ControlPlaneUiState(storeState = store.load()))
    val uiState: StateFlow<ControlPlaneUiState> = _uiState.asStateFlow()

    init {
        refreshAll()
    }

    fun clearBanner() {
        _uiState.update { it.copy(bannerMessage = null) }
    }

    fun addOrUpdateFeed(
        name: String,
        subscribeInput: String,
        e2eeKey: String,
        token: String,
        isSelf: Boolean,
    ): String? {
        val parsed = NtfyClient.parsePairingPayload(subscribeInput)
            ?: return "Enter a valid ntfy link (e.g. https://ntfy.sh/fa-...) or topic name."

        val effectiveKey = e2eeKey.trim().ifEmpty { parsed.e2eeKey }
        val effectiveToken = token.trim().ifEmpty { parsed.token }
        val cleanName = name.trim().ifEmpty {
            parsed.name.ifEmpty { if (isSelf) "My Devices" else "Partner" }
        }
        val feed = PartnerFeed(
            id = if (isSelf) "self" else UUID.randomUUID().toString(),
            name = cleanName,
            serverUrl = parsed.serverUrl,
            topic = parsed.topic,
            token = effectiveToken,
            e2eeKey = effectiveKey,
            isSelf = isSelf,
        )
        val next = store.upsertFeed(feed)
        val e2eeTag = if (feed.isEncrypted) " (E2EE)" else ""
        _uiState.update {
            it.copy(
                storeState = next,
                bannerMessage = if (isSelf) {
                    "Saved your outgoing feed$e2eeTag."
                } else {
                    "Added partner $cleanName$e2eeTag."
                },
            )
        }
        refreshAll()
        return null
    }

    fun removeFeed(feedId: String) {
        val next = store.removeFeed(feedId)
        _uiState.update { it.copy(storeState = next, bannerMessage = "Removed feed.") }
    }

    fun saveDaemonConfig(url: String, token: String) {
        val next = store.updateDaemonConfig(url, token)
        _uiState.update {
            it.copy(
                storeState = next,
                bannerMessage = "Saved daemon settings.",
            )
        }
        refreshDaemonOnly()
    }

    fun setNotifyOnAllClear(enabled: Boolean) {
        val next = store.updateNotifyOnAllClear(enabled)
        _uiState.update { it.copy(storeState = next) }
    }

    fun refreshAll() {
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(isRefreshing = true) }
            val current = store.load()
            var latestState = current
            val errors = mutableListOf<String>()

            for (feed in current.feeds) {
                val res = ntfy.fetchMessages(feed)
                res.onSuccess { fetched ->
                    val (updated, brandNew) = store.mergeFetchedMessages(feed.id, fetched)
                    latestState = updated
                    if (!feed.isSelf && feed.lastSeenMessageId != null) {
                        for (msg in brandNew) {
                            if (msg.isAlert || updated.notifyOnAllClear) {
                                NotificationHelper.notifyDigest(getApplication(), msg)
                            }
                        }
                    }
                }.onFailure { err ->
                    errors += "${feed.name}: ${err.message ?: "sync failed"}"
                }
            }

            _uiState.update {
                it.copy(
                    storeState = latestState,
                    isRefreshing = false,
                    bannerMessage = errors.firstOrNull(),
                )
            }

            refreshDaemonBlocking(latestState.daemonUrl, latestState.daemonToken)
        }
    }

    fun refreshDaemonOnly() {
        viewModelScope.launch(Dispatchers.IO) {
            val st = store.load()
            refreshDaemonBlocking(st.daemonUrl, st.daemonToken)
        }
    }

    fun flushRemoteDaemon() {
        viewModelScope.launch(Dispatchers.IO) {
            val st = store.load()
            if (st.daemonUrl.isBlank()) return@launch
            val res = daemon.flushStage2(st.daemonUrl, st.daemonToken)
            res.onSuccess { stats ->
                _uiState.update {
                    it.copy(
                        bannerMessage = "Stage 2 flushed: ${stats.processed} processed (${stats.flagged} flagged, ${stats.dismissed} dismissed).",
                    )
                }
                refreshDaemonBlocking(st.daemonUrl, st.daemonToken)
            }.onFailure { err ->
                _uiState.update {
                    it.copy(bannerMessage = "Flush failed: ${err.message}")
                }
            }
        }
    }

    private fun refreshDaemonBlocking(url: String, token: String) {
        if (url.isBlank()) {
            _uiState.update {
                it.copy(daemonStatus = null, daemonRecent = null, daemonError = null)
            }
            return
        }
        val statusRes = daemon.fetchStatus(url, token)
        val recentRes = daemon.fetchRecentEvents(url, token)
        _uiState.update {
            it.copy(
                daemonStatus = statusRes.getOrNull(),
                daemonRecent = recentRes.getOrNull(),
                daemonError = statusRes.exceptionOrNull()?.message,
            )
        }
    }
}
