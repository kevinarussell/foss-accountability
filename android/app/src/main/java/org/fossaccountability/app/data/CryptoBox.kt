package org.fossaccountability.app.data

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.nio.charset.StandardCharsets
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

@Serializable
data class EncryptedEnvelope(
    val v: Int = 0,
    val alg: String = "",
    val nonce: String = "",
    val ct: String = "",
)

/**
 * Pure-stdlib AES-256-GCM decryption matching Rust `crates/core/src/crypto.rs` byte-for-byte.
 * Uses Android's built-in JCA AES/GCM/NoPadding with AAD `foss-accountability.v1`.
 */
object CryptoBox {
    private const val ENVELOPE_VERSION = 1
    private const val ENVELOPE_ALG = "aes-256-gcm"
    private val ENVELOPE_AAD = "foss-accountability.v1".toByteArray(StandardCharsets.UTF_8)
    private val json = Json { ignoreUnknownKeys = true }

    fun parseEnvelope(raw: String): EncryptedEnvelope? {
        val trimmed = raw.trim()
        if (!trimmed.startsWith("{") || !trimmed.contains("\"alg\"")) return null
        val env = runCatching { json.decodeFromString<EncryptedEnvelope>(trimmed) }.getOrNull()
            ?: return null
        return if (env.v == ENVELOPE_VERSION && env.alg == ENVELOPE_ALG && env.nonce.isNotBlank() && env.ct.isNotBlank()) {
            env
        } else {
            null
        }
    }

    fun decryptEnvelope(keyB64Url: String, envelope: EncryptedEnvelope): Result<String> = runCatching {
        require(envelope.v == ENVELOPE_VERSION && envelope.alg == ENVELOPE_ALG) {
            "Unsupported envelope v=${envelope.v} alg=${envelope.alg}"
        }
        val decoder = Base64.getUrlDecoder()
        val keyBytes = decoder.decode(keyB64Url.trim())
        require(keyBytes.size == 32) { "Symmetric key must be 32 bytes (256 bits)" }

        val nonceBytes = decoder.decode(envelope.nonce.trim())
        require(nonceBytes.size == 12) { "GCM nonce must be 12 bytes" }

        val ctBytes = decoder.decode(envelope.ct.trim())

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val keySpec = SecretKeySpec(keyBytes, "AES")
        val gcmSpec = GCMParameterSpec(128, nonceBytes)
        cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmSpec)
        cipher.updateAAD(ENVELOPE_AAD)

        val plaintext = cipher.doFinal(ctBytes)
        String(plaintext, StandardCharsets.UTF_8)
    }
}
