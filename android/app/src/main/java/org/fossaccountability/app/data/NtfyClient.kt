package org.fossaccountability.app.data

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.OkHttpClient
import okhttp3.Request
import org.fossaccountability.app.model.DigestMessage
import org.fossaccountability.app.model.PartnerFeed
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit

data class PairingPayload(
    val subscribeUrl: String,
    val serverUrl: String,
    val topic: String,
    val name: String = "",
    val isSelf: Boolean = false,
    val token: String = "",
)

@Serializable
private data class NtfyRawEvent(
    val id: String = "",
    val time: Long = 0,
    val event: String = "",
    val title: String? = null,
    val message: String? = null,
    val priority: Int = 3,
    val tags: List<String> = emptyList(),
)

/**
 * Lightweight FOSS ntfy JSON polling client (no Google FCM required).
 * Uses `GET {server}/{topic}/json?poll=1&since={lastId|24h}` with optional Bearer auth.
 */
class NtfyClient(
    private val http: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .build(),
) {
    private val json = Json { ignoreUnknownKeys = true }

    companion object {
        /**
         * Parses a scanned QR code or pasted link:
         * - `fossacct://pair?url=https%3A%2F%2Fntfy.sh%2Ffa-...&name=Kevin&role=partner&token=...`
         * - `https://ntfy.sh/fa-...`
         * - bare topic `fa-...`
         */
        fun parsePairingPayload(raw: String, fallbackServer: String = "https://ntfy.sh"): PairingPayload? {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return null

            if (trimmed.startsWith("fossacct://", ignoreCase = true)) {
                return runCatching {
                    val uri = URI(trimmed)
                    val params = parseQueryParams(uri.rawQuery.orEmpty())
                    val targetUrl = params["url"] ?: return null
                    val (server, topic) = parseSubscribeInput(targetUrl, fallbackServer) ?: return null
                    PairingPayload(
                        subscribeUrl = "$server/$topic",
                        serverUrl = server,
                        topic = topic,
                        name = params["name"].orEmpty(),
                        isSelf = params["role"].equals("self", ignoreCase = true),
                        token = params["token"].orEmpty(),
                    )
                }.getOrNull()
            }

            val (server, topic) = parseSubscribeInput(trimmed, fallbackServer) ?: return null
            return PairingPayload(
                subscribeUrl = "$server/$topic",
                serverUrl = server,
                topic = topic,
            )
        }

        private fun parseQueryParams(rawQuery: String): Map<String, String> {
            if (rawQuery.isBlank()) return emptyMap()
            return rawQuery.split("&")
                .mapNotNull { pair ->
                    val idx = pair.indexOf('=')
                    if (idx <= 0) return@mapNotNull null
                    val k = URLDecoder.decode(pair.substring(0, idx), StandardCharsets.UTF_8.name())
                    val v = URLDecoder.decode(pair.substring(idx + 1), StandardCharsets.UTF_8.name())
                    k to v
                }
                .toMap()
        }

        /**
         * Parses either a full ntfy subscribe URL (`https://ntfy.sh/fa-22b5...`)
         * or a bare topic (`fa-22b5...`, defaulting to `https://ntfy.sh`).
         */
        fun parseSubscribeInput(raw: String, fallbackServer: String = "https://ntfy.sh"): Pair<String, String>? {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return null

            if (!trimmed.contains("://")) {
                val cleanTopic = trimmed.trim('/')
                return if (cleanTopic.isEmpty()) null else fallbackServer.trimEnd('/') to cleanTopic
            }

            return runCatching {
                val uri = URI(trimmed)
                val scheme = uri.scheme?.lowercase()
                if (scheme != "https" && scheme != "http") return null
                val host = uri.host ?: return null
                val portPart = if (uri.port != -1) ":${uri.port}" else ""
                val server = "$scheme://$host$portPart"
                val topic = uri.path.trim('/')
                if (topic.isEmpty()) null else server to topic
            }.getOrNull()
        }
    }

    fun fetchMessages(feed: PartnerFeed, defaultWindow: String = "72h"): Result<List<DigestMessage>> =
        runCatching {
            val since = feed.lastSeenMessageId?.takeIf { it.isNotBlank() } ?: defaultWindow
            val url = "${feed.subscribeUrl()}/json?poll=1&since=$since"

            val reqBuilder = Request.Builder()
                .url(url)
                .get()
                .header("Accept", "application/x-ndjson")

            if (feed.token.isNotBlank()) {
                reqBuilder.header("Authorization", "Bearer ${feed.token.trim()}")
            }

            http.newCall(reqBuilder.build()).execute().use { resp ->
                if (!resp.isSuccessful) {
                    error("ntfy HTTP ${resp.code} for ${feed.name}")
                }
                val body = resp.body?.string().orEmpty()
                body.lineSequence()
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                    .mapNotNull { line ->
                        runCatching { json.decodeFromString<NtfyRawEvent>(line) }.getOrNull()
                    }
                    .filter { it.event == "message" && it.id.isNotBlank() }
                    .map { raw ->
                        val title = raw.title?.takeIf { it.isNotBlank() } ?: "Accountability Digest"
                        val msgBody = raw.message.orEmpty()
                        val isAlert = raw.priority >= 4 ||
                            raw.tags.any { it.equals("warning", ignoreCase = true) } ||
                            title.contains("flagged", ignoreCase = true) ||
                            msgBody.contains("Items to review", ignoreCase = true)

                        DigestMessage(
                            id = raw.id,
                            feedId = feed.id,
                            feedName = feed.name,
                            isSelf = feed.isSelf,
                            timestampEpochSec = raw.time,
                            title = title,
                            body = msgBody,
                            priority = raw.priority,
                            isAlert = isAlert,
                        )
                    }
                    .toList()
            }
        }
}
