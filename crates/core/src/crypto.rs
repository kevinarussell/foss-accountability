use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

pub const ENVELOPE_VERSION: u8 = 1;
pub const ENVELOPE_ALG: &str = "aes-256-gcm";
pub const ENVELOPE_AAD: &[u8] = b"foss-accountability.v1";

/// Wire format transmitted over an untrusted relay (such as ntfy.sh).
/// The relay only sees this opaque AES-256-GCM envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub v: u8,
    pub alg: String,
    pub nonce: String,
    pub ct: String,
}

/// Generates a fresh 256-bit symmetric key encoded as URL-safe base64 (43 ASCII chars).
pub fn generate_symmetric_key() -> Result<String> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|e| {
        CoreError::InvalidConfig(format!("failed to generate cryptographic key: {e}"))
    })?;
    Ok(URL_SAFE_NO_PAD.encode(key))
}

pub fn decode_symmetric_key(key_b64: &str) -> Result<[u8; 32]> {
    let bytes = URL_SAFE_NO_PAD
        .decode(key_b64.trim())
        .map_err(|e| CoreError::InvalidConfig(format!("invalid base64url symmetric key: {e}")))?;
    if bytes.len() != 32 {
        return Err(CoreError::InvalidConfig(format!(
            "symmetric key must be 32 bytes (256 bits), got {} bytes",
            bytes.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

pub fn encrypt_json(key_b64: &str, plaintext: &str) -> Result<EncryptedEnvelope> {
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes).map_err(|e| {
        CoreError::InvalidConfig(format!("failed to generate cryptographic nonce: {e}"))
    })?;
    encrypt_json_with_nonce(key_b64, nonce_bytes, plaintext)
}

pub fn encrypt_json_with_nonce(
    key_b64: &str,
    nonce_bytes: [u8; 12],
    plaintext: &str,
) -> Result<EncryptedEnvelope> {
    let key = decode_symmetric_key(key_b64)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| CoreError::InvalidConfig(format!("AES-256-GCM init error: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad: ENVELOPE_AAD,
            },
        )
        .map_err(|e| CoreError::Notification(format!("AES-256-GCM encryption failed: {e}")))?;

    Ok(EncryptedEnvelope {
        v: ENVELOPE_VERSION,
        alg: ENVELOPE_ALG.to_string(),
        nonce: URL_SAFE_NO_PAD.encode(nonce_bytes),
        ct: URL_SAFE_NO_PAD.encode(ciphertext),
    })
}

pub fn decrypt_json(key_b64: &str, envelope: &EncryptedEnvelope) -> Result<String> {
    if envelope.v != ENVELOPE_VERSION || envelope.alg != ENVELOPE_ALG {
        return Err(CoreError::Notification(format!(
            "unsupported encrypted envelope v={} alg={}",
            envelope.v, envelope.alg
        )));
    }
    let key = decode_symmetric_key(key_b64)?;
    let nonce_vec = URL_SAFE_NO_PAD
        .decode(envelope.nonce.trim())
        .map_err(|e| CoreError::Notification(format!("invalid nonce encoding: {e}")))?;
    if nonce_vec.len() != 12 {
        return Err(CoreError::Notification(format!(
            "invalid nonce length: expected 12, got {}",
            nonce_vec.len()
        )));
    }
    let ct_vec = URL_SAFE_NO_PAD
        .decode(envelope.ct.trim())
        .map_err(|e| CoreError::Notification(format!("invalid ciphertext encoding: {e}")))?;

    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| CoreError::InvalidConfig(format!("AES-256-GCM init error: {e}")))?;
    let plaintext_bytes = cipher
        .decrypt(
            Nonce::from_slice(&nonce_vec),
            Payload {
                msg: &ct_vec,
                aad: ENVELOPE_AAD,
            },
        )
        .map_err(|_| {
            CoreError::Notification("AES-256-GCM decryption failed (wrong key or tampered payload)".to_string())
        })?;

    String::from_utf8(plaintext_bytes)
        .map_err(|e| CoreError::Notification(format!("decrypted payload is not valid UTF-8: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_encrypt_and_decrypt_and_reject_wrong_key() {
        let key = generate_symmetric_key().unwrap();
        assert_eq!(key.len(), 43);

        let plaintext = r#"{"schema":"foss-accountability.digest.v1","status":"all_clear"}"#;
        let env = encrypt_json(&key, plaintext).unwrap();
        assert_eq!(env.v, 1);
        assert_eq!(env.alg, "aes-256-gcm");
        assert!(!env.ct.contains("all_clear"));

        let decrypted = decrypt_json(&key, &env).unwrap();
        assert_eq!(decrypted, plaintext);

        let wrong_key = generate_symmetric_key().unwrap();
        assert!(decrypt_json(&wrong_key, &env).is_err());
    }

    /// Deterministic cross-language test vector mirrored in Android's `CryptoBoxTest.kt`
    /// to guarantee byte-for-byte Rust <-> Kotlin AES-256-GCM interoperability.
    #[test]
    fn deterministic_cross_platform_test_vector() {
        let key_bytes = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let nonce_bytes = [
            0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
            0xa8, 0xa9, 0xaa, 0xab,
        ];
        let key_b64 = URL_SAFE_NO_PAD.encode(key_bytes);
        let msg = r#"{"schema":"foss-accountability.digest.v1","kind":"test_ping","status":"all_clear"}"#;

        let env = encrypt_json_with_nonce(&key_b64, nonce_bytes, msg).unwrap();
        assert_eq!(key_b64, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8");
        assert_eq!(env.nonce, "oKGio6Slpqeoqaqr");
        assert_eq!(decrypt_json(&key_b64, &env).unwrap(), msg);
        // Verify deterministic ciphertext matches Android's javax.crypto AES/GCM/NoPadding
        assert_eq!(
            env.ct,
            "nToPTi2ub95AX6W1aAmz8xHPOn_n2TYN_mdK7wvSW2W7ESKM2wwlDH2wJqNgFOfbfTkyLRGkRQ4oMGx8iFL2xNXI8BwSn8aBmI6ge-Orrcjvdg9DdPOvk1LH8z6kUNpeN14"
        );
    }
}
