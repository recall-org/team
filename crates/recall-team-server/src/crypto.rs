use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::rand_core::RngCore;
use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Result, anyhow, bail};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::kms::KmsProvider;

const BLOB_VERSION_RAW: u8 = 1;
const BLOB_VERSION_DEFLATE: u8 = 2;
const COMPRESS_MIN_BYTES: usize = 256;
pub const MAX_DECOMPRESSED_BLOB_BYTES: u64 = 128 * 1024 * 1024;
const NONCE_LEN: usize = 12;
const DEK_WRAP_AAD: &[u8] = b"recall-team/dek-wrap/v1";

pub struct LocalEnvelopeKms {
    kek: [u8; 32],
    revoked: AtomicBool,
}

impl Drop for LocalEnvelopeKms {
    fn drop(&mut self) {
        self.kek.zeroize();
    }
}

impl LocalEnvelopeKms {
    pub fn new(kek: [u8; 32]) -> Self {
        Self {
            kek,
            revoked: AtomicBool::new(false),
        }
    }

    pub fn from_hex(hex_key: &str) -> Result<Self> {
        let raw =
            hex::decode(hex_key.trim()).map_err(|err| anyhow!("invalid master key hex: {err}"))?;
        if raw.len() != 32 {
            bail!("master key must be 32 bytes (64 hex chars)");
        }
        let mut kek = [0u8; 32];
        kek.copy_from_slice(&raw);
        Ok(Self::new(kek))
    }

    pub fn set_revoked(&self, revoked: bool) {
        self.revoked.store(revoked, Ordering::SeqCst);
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
    }
}

impl KmsProvider for LocalEnvelopeKms {
    fn wrap_dek(&self, dek: &[u8; 32]) -> Result<Vec<u8>> {
        if self.is_revoked() {
            bail!("kms grant revoked or unavailable");
        }
        encrypt_blob(&self.kek, DEK_WRAP_AAD, dek)
    }

    fn unwrap_dek(&self, wrapped: &[u8]) -> Result<[u8; 32]> {
        if self.is_revoked() {
            bail!("kms grant revoked or unavailable");
        }
        let mut plain = decrypt_blob(&self.kek, DEK_WRAP_AAD, wrapped)?;
        if plain.len() != 32 {
            plain.zeroize();
            bail!("unwrapped dek has invalid length");
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&plain);
        plain.zeroize();
        Ok(out)
    }
}

pub fn generate_random_32() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

pub fn generate_secret_token(prefix: &str) -> String {
    let mut bytes = generate_random_32();
    let token = format!("{prefix}{}", hex::encode(bytes));
    bytes.zeroize();
    token
}

pub fn sha256_hex(input: &[u8]) -> String {
    hex::encode(Sha256::digest(input))
}

pub fn session_aad(tenant_id: &str, project_id: &str, session_id: &str, field: &str) -> Vec<u8> {
    format!("recall-team/v1/{tenant_id}/{project_id}/{session_id}/{field}").into_bytes()
}

fn blob_aad(aad: &[u8], version: u8) -> Vec<u8> {
    if version == BLOB_VERSION_DEFLATE {
        let mut out = Vec::with_capacity(aad.len() + 3);
        out.extend_from_slice(aad);
        out.extend_from_slice(b"/v2");
        out
    } else {
        aad.to_vec()
    }
}

pub fn encrypt_blob(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    if plaintext.len() as u64 > MAX_DECOMPRESSED_BLOB_BYTES {
        bail!(
            "plaintext blob exceeds maximum size of {} bytes",
            MAX_DECOMPRESSED_BLOB_BYTES
        );
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("invalid aes-256-gcm key"))?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let (version, mut compressed_buf) = if plaintext.len() >= COMPRESS_MIN_BYTES {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
        encoder
            .write_all(plaintext)
            .map_err(|err| anyhow!("deflate compression failed: {err}"))?;
        let mut compressed = encoder
            .finish()
            .map_err(|err| anyhow!("deflate compression finish failed: {err}"))?;
        if compressed.len() < plaintext.len() {
            (BLOB_VERSION_DEFLATE, Some(compressed))
        } else {
            compressed.zeroize();
            (BLOB_VERSION_RAW, None)
        }
    } else {
        (BLOB_VERSION_RAW, None)
    };
    let msg = compressed_buf.as_deref().unwrap_or(plaintext);
    let eff_aad = blob_aad(aad, version);
    let encrypted = cipher
        .encrypt(nonce, Payload { msg, aad: &eff_aad })
        .map_err(|_| anyhow!("aes-256-gcm encryption failed"));
    if let Some(buf) = compressed_buf.as_mut() {
        buf.zeroize();
    }
    let ciphertext = encrypted?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
    out.push(version);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn decrypt_blob(key: &[u8; 32], aad: &[u8], blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < 1 + NONCE_LEN + 16 {
        bail!("ciphertext blob is truncated");
    }
    let version = blob[0];
    if version != BLOB_VERSION_RAW && version != BLOB_VERSION_DEFLATE {
        bail!("unsupported ciphertext blob version: {version}");
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("invalid aes-256-gcm key"))?;
    let nonce = Nonce::from_slice(&blob[1..1 + NONCE_LEN]);
    let eff_aad = blob_aad(aad, version);
    let mut decrypted = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &blob[1 + NONCE_LEN..],
                aad: &eff_aad,
            },
        )
        .map_err(|_| anyhow!("aes-256-gcm decryption failed"))?;
    match version {
        BLOB_VERSION_RAW => {
            if decrypted.len() as u64 > MAX_DECOMPRESSED_BLOB_BYTES {
                decrypted.zeroize();
                bail!(
                    "decompressed blob exceeds maximum size of {} bytes",
                    MAX_DECOMPRESSED_BLOB_BYTES
                );
            }
            Ok(decrypted)
        }
        BLOB_VERSION_DEFLATE => {
            let mut decoder =
                DeflateDecoder::new(decrypted.as_slice()).take(MAX_DECOMPRESSED_BLOB_BYTES + 1);
            let mut decompressed = Zeroizing::new(Vec::new());
            let read_res = decoder.read_to_end(&mut decompressed);
            decrypted.zeroize();
            read_res.map_err(|err| anyhow!("deflate decompression failed: {err}"))?;
            if decompressed.len() as u64 > MAX_DECOMPRESSED_BLOB_BYTES {
                bail!(
                    "decompressed blob exceeds maximum size of {} bytes",
                    MAX_DECOMPRESSED_BLOB_BYTES
                );
            }
            Ok(std::mem::take(&mut *decompressed))
        }
        _ => unreachable!(),
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip_and_aad_binding() {
        let kms = LocalEnvelopeKms::new(generate_random_32());
        let dek = generate_random_32();
        let wrapped = kms.wrap_dek(&dek).unwrap();
        assert_eq!(kms.unwrap_dek(&wrapped).unwrap(), dek);

        let aad = session_aad("t1", "p1", "s1", "header");
        let blob = encrypt_blob(&dek, &aad, b"secret transcript").unwrap();
        assert_eq!(
            decrypt_blob(&dek, &aad, &blob).unwrap(),
            b"secret transcript"
        );

        let wrong_aad = session_aad("t1", "p2", "s1", "header");
        assert!(decrypt_blob(&dek, &wrong_aad, &blob).is_err());

        kms.set_revoked(true);
        assert!(kms.unwrap_dek(&wrapped).is_err());
    }

    #[test]
    fn legacy_v1_blob_decrypts_cleanly() {
        let dek = generate_random_32();
        let aad = session_aad("t1", "p1", "s1", "messages");
        let plaintext = serde_json::json!({
            "role": "assistant",
            "content": "legacy v1 transcript payload ".repeat(30),
        })
        .to_string()
        .into_bytes();
        assert!(plaintext.len() >= COMPRESS_MIN_BYTES);

        let cipher = Aes256Gcm::new_from_slice(&dek).unwrap();
        let nonce_bytes = [42u8; NONCE_LEN];
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .unwrap();
        let mut legacy_blob = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
        legacy_blob.push(BLOB_VERSION_RAW);
        legacy_blob.extend_from_slice(&nonce_bytes);
        legacy_blob.extend_from_slice(&ciphertext);

        assert_eq!(decrypt_blob(&dek, &aad, &legacy_blob).unwrap(), plaintext);
        let wrong_aad = session_aad("t1", "p1", "s2", "messages");
        assert!(decrypt_blob(&dek, &wrong_aad, &legacy_blob).is_err());
    }

    #[test]
    fn small_payload_stays_v1_and_large_json_compresses_to_v2() {
        let dek = generate_random_32();
        let aad = session_aad("t1", "p1", "s1", "events");

        let small = vec![b'a'; COMPRESS_MIN_BYTES - 1];
        let small_blob = encrypt_blob(&dek, &aad, &small).unwrap();
        assert_eq!(small_blob[0], BLOB_VERSION_RAW);
        assert_eq!(decrypt_blob(&dek, &aad, &small_blob).unwrap(), small);

        let entries: Vec<_> = (0..32)
            .map(|i| {
                serde_json::json!({
                    "index": i,
                    "role": "assistant",
                    "tool": "read_file",
                    "path": "crates/recall-team-server/src/crypto.rs",
                    "summary": "verified encrypted session payload compression roundtrip"
                })
            })
            .collect();
        let json_bytes = serde_json::to_vec(&entries).unwrap();
        assert!(json_bytes.len() >= COMPRESS_MIN_BYTES);

        let compressed_blob = encrypt_blob(&dek, &aad, &json_bytes).unwrap();
        assert_eq!(compressed_blob[0], BLOB_VERSION_DEFLATE);
        assert!(compressed_blob.len() * 3 <= json_bytes.len());
        assert_eq!(
            decrypt_blob(&dek, &aad, &compressed_blob).unwrap(),
            json_bytes
        );

        let wrong_aad = session_aad("t1", "p2", "s1", "events");
        assert!(decrypt_blob(&dek, &wrong_aad, &compressed_blob).is_err());
    }

    #[test]
    fn oversized_decompressed_v2_blob_fails_safely() {
        let dek = generate_random_32();
        let aad = session_aad("t1", "p1", "s1", "events");
        let oversized = vec![0u8; MAX_DECOMPRESSED_BLOB_BYTES as usize + 1];
        let enc_err = encrypt_blob(&dek, &aad, &oversized).unwrap_err();
        assert!(enc_err.to_string().contains("exceeds maximum size"));

        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&oversized).unwrap();
        let compressed = encoder.finish().unwrap();
        let cipher = Aes256Gcm::new_from_slice(&dek).unwrap();
        let nonce_bytes = [7u8; NONCE_LEN];
        let eff_aad = blob_aad(&aad, BLOB_VERSION_DEFLATE);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &compressed,
                    aad: &eff_aad,
                },
            )
            .unwrap();
        let mut forged = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
        forged.push(BLOB_VERSION_DEFLATE);
        forged.extend_from_slice(&nonce_bytes);
        forged.extend_from_slice(&ciphertext);

        let err = decrypt_blob(&dek, &aad, &forged).unwrap_err();
        assert!(err.to_string().contains("exceeds maximum size"));

        let raw_ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &oversized,
                    aad: &aad,
                },
            )
            .unwrap();
        let mut forged_raw = Vec::with_capacity(1 + NONCE_LEN + raw_ct.len());
        forged_raw.push(BLOB_VERSION_RAW);
        forged_raw.extend_from_slice(&nonce_bytes);
        forged_raw.extend_from_slice(&raw_ct);

        let raw_err = decrypt_blob(&dek, &aad, &forged_raw).unwrap_err();
        assert!(raw_err.to_string().contains("exceeds maximum size"));
    }

    #[test]
    fn flipping_v2_version_byte_to_v1_fails_aad_check() {
        let dek = generate_random_32();
        let aad = session_aad("t1", "p1", "s1", "messages");
        let payload = "version_tag_aad_binding_payload ".repeat(32);
        let mut blob = encrypt_blob(&dek, &aad, payload.as_bytes()).unwrap();
        assert_eq!(blob[0], BLOB_VERSION_DEFLATE);
        blob[0] = BLOB_VERSION_RAW;
        assert!(decrypt_blob(&dek, &aad, &blob).is_err());
    }
}
