package org.fossaccountability.app.data

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.OkHttpClient
import okhttp3.Request
import org.fossaccountability.app.model.DigestMessage
import org.fossaccountability.app.model.PartnerFeed
import org.fossaccountability.app.model.StructuredDigestPayload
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
    val e2eeKey: String = "",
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
 * Transparently decrypts AES-256-GCM envelopes using the partner's symmetric key and decodes
 * structured `foss-accountability.digest.v1` JSON payloads.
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
         * - `fossacct://pair?url=https%3A%2F%2Fntfy.sh%2Ffa-...&name=Kevin&role=partner&key=...&token=...`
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
                        e2eeKey = params["key"].orEmpty(),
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
                    .map { raw -> decodeMessage(feed, raw) }
                    .toList()
            }
        }

    private fun decodeMessage(feed: PartnerFeed, raw: NtfyRawEvent): DigestMessage {
        val rawBody = raw.message.orEmpty()
        val envelope = CryptoBox.parseEnvelope(rawBody)

        if (envelope != null) {
            if (feed.e2eeKey.isBlank()) {
                return DigestMessage(
                    id = raw.id,
                    feedId = feed.id,
                    feedName = feed.name,
                    isSelf = feed.isSelf,
                    timestampEpochSec = raw.time,
                    title = "Encrypted digest (key required)",
                    body = "Scan ${feed.name}'s pairing QR code to add the symmetric E2EE key.",
                    priority = 3,
                    isAlert = false,
                    wasEncrypted = true,
                    decryptionFailed = true,
                )
            }

            val decrypted = CryptoBox.decryptEnvelope(feed.e2eeKey, envelope).getOrNull()
            if (decrypted == null) {
                return DigestMessage(
                    id = raw.id,
                    feedId = feed.id,
                    feedName = feed.name,
                    isSelf = feed.isSelf,
                    timestampEpochSec = raw.time,
                    title = "Unable to decrypt digest",
                    body = "Key mismatch or rotated key — re-scan ${feed.name}'s pairing QR code.",
                    priority = 4,
                    isAlert = true,
                    wasEncrypted = true,
                    decryptionFailed = true,
                )
            }

            return buildFromPlaintext(feed, raw, decrypted, wasEncrypted = true)
        }

        return buildFromPlaintext(feed, raw, rawBody, wasEncrypted = false)
    }

    private fun buildFromPlaintext(
        feed: PartnerFeed,
        raw: NtfyRawEvent,
        plaintext: String,
        wasEncrypted: Boolean,
    ): DigestMessage {
        val structured = parseStructuredPayload(plaintext)
        if (structured != null) {
            val title = when {
                structured.isTestPing -> "Connection verified"
                structured.isReviewNeeded -> {
                    val count = structured.flagged.size + structured.configChanges.size
                    "$count item${if (count == 1) "" else "s"} to review (${structured.windowHours}h)"
                }
                else -> "All clear (${structured.windowHours}h)"
            }
            return DigestMessage(
                id = raw.id,
                feedId = feed.id,
                feedName = feed.name,
                isSelf = feed.isSelf,
                timestampEpochSec = raw.time,
                title = title,
                body = structured.compactSummaryLine(),
                priority = if (structured.isReviewNeeded) 4 else 2,
                isAlert = structured.isReviewNeeded,
                wasEncrypted = wasEncrypted,
                decryptionFailed = false,
                structured = structured,
            )
        }

        // Graceful fallback for legacy plaintext/Markdown messages.
        val title = raw.title?.takeIf { it.isNotBlank() } ?: "Accountability Digest"
        val isAlert = raw.priority >= 4 ||
            raw.tags.any { it.equals("warning", ignoreCase = true) } ||
            title.contains("flagged", ignoreCase = true) ||
            plaintext.contains("Items to review", ignoreCase = true)

        return DigestMessage(
            id = raw.id,
            feedId = feed.id,
            feedName = feed.name,
            isSelf = feed.isSelf,
            timestampEpochSec = raw.time,
            title = title,
            body = plaintext,
            priority = raw.priority,
            isAlert = isAlert,
            wasEncrypted = wasEncrypted,
        )
    }

    private fun parseStructuredPayload(raw: String): StructuredDigestPayload? {
        val trimmed = raw.trim()
        if (!trimmed.startsWith("{") || !trimmed.contains("foss-accountability.digest.v1")) {
            return null
        }
        return runCatching { json.decodeFromString<StructuredDigestPayload>(trimmed) }
            .getOrNull()
            ?.takeIf { it.schema == "foss-accountability.digest.v1" }
    }
}
