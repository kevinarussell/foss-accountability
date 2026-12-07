package org.fossaccountability.app.data

import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.fossaccountability.app.model.DaemonDrainStats
import org.fossaccountability.app.model.DaemonRecentEventsResponse
import org.fossaccountability.app.model.DaemonStatusSnapshot
import java.util.concurrent.TimeUnit

/**
 * Optional client for talking directly to your Linux desktop or Pi-hole sidecar daemon
 * over LAN / Tailscale (`GET /v1/status`, `GET /v1/events/recent`, `POST /v1/worker/flush`).
 */
class DaemonClient(
    private val http: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(10, TimeUnit.SECONDS)
        .build(),
) {
    private val json = Json { ignoreUnknownKeys = true }
    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()

    fun fetchStatus(baseUrl: String, token: String): Result<DaemonStatusSnapshot> = runCatching {
        val raw = get(baseUrl, "/v1/status", token)
        json.decodeFromString<DaemonStatusSnapshot>(raw)
    }

    fun fetchRecentEvents(baseUrl: String, token: String, limit: Int = 20): Result<DaemonRecentEventsResponse> =
        runCatching {
            val raw = get(baseUrl, "/v1/events/recent?limit=$limit", token)
            json.decodeFromString<DaemonRecentEventsResponse>(raw)
        }

    fun flushStage2(baseUrl: String, token: String): Result<DaemonDrainStats> = runCatching {
        val url = "${baseUrl.trimEnd('/')}/v1/worker/flush"
        val req = Request.Builder()
            .url(url)
            .post("{}".toRequestBody(jsonMediaType))
            .apply {
                if (token.isNotBlank()) header("Authorization", "Bearer ${token.trim()}")
            }
            .build()

        http.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) error("Daemon HTTP ${resp.code}")
            json.decodeFromString<DaemonDrainStats>(resp.body?.string().orEmpty())
        }
    }

    private fun get(baseUrl: String, path: String, token: String): String {
        val url = "${baseUrl.trimEnd('/')}$path"
        val req = Request.Builder()
            .url(url)
            .get()
            .apply {
                if (token.isNotBlank()) header("Authorization", "Bearer ${token.trim()}")
            }
            .build()

        http.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) error("Daemon HTTP ${resp.code}")
            return resp.body?.string().orEmpty()
        }
    }
}
