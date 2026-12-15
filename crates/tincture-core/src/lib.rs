//! Tincture Core: domain types, errors, BLAKE3 streaming TeeWriter, and virtual path utilities.

pub mod catalog;
pub mod error;
pub mod events;
pub mod hash;
pub mod lancache_types;
pub mod ledger;
pub mod path;
pub mod redaction;
pub mod roaming;
pub mod secret_box;
pub mod steam_scripts_types;
pub mod tincenc;
pub mod types;

pub use catalog::{
    decode_offsite_catalog_jsonl, decrypt_offsite_catalog_file, decrypt_offsite_catalog_tincenc,
    encode_offsite_catalog_jsonl, encrypt_offsite_catalog_tincenc3,
    encrypt_offsite_catalog_tincenc3_with_params, OffsiteCatalogEntry, OFFSITE_CATALOG_REL_PATH,
};
pub use error::{Result, TinctureError};
pub use events::ActivityEvent;
pub use hash::{
    hash_bytes_blake3, hash_file_blake3, hash_file_quick_blake3, quick_blake3_bytes,
    Blake3TeeWriter, QUICK_BLAKE3_FULL_LIMIT_BYTES, QUICK_BLAKE3_WINDOW_BYTES,
};
pub use lancache_types::*;
pub use ledger::{
    decode_offline_ledger_jsonl, decrypt_offline_ledger_file, decrypt_offline_ledger_tincenc,
    encode_offline_ledger_jsonl, encrypt_offline_ledger_tincenc3,
    encrypt_offline_ledger_tincenc3_with_params, OfflineLedgerEntry, OFFSITE_LEDGER_REL_PATH,
};
pub use path::{
    ancestor_dir_paths, normalize_virtual_path, relative_pool_disk_path, split_parent_and_name,
    validate_slug,
};
pub use redaction::{is_sensitive_field_key, redact_sensitive_text, redact_webhook_url};
pub use roaming::{
    decode_pool_catalog_json, decode_roaming_journal_jsonl, encode_pool_catalog_json,
    encode_roaming_journal_jsonl, parse_roaming_journal_jsonl_lenient,
    validate_roaming_relative_disk_path, validate_roaming_virtual_path, PoolCatalogFileEntry,
    PoolCatalogSnapshot, RoamingJournalEntry, POOL_CATALOG_REL_PATH, ROAMING_JOURNAL_REL_PATH,
};
pub use secret_box::{
    harden_secret_path_acl, SecretBox, ENCRYPTED_SECRET_PREFIX, MASTER_KEY_ENV,
    MASTER_KEY_FILE_NAME,
};
pub use steam_scripts_types::{
    SteamHostDeviceShareCommand, SteamHostShareCommands, SteamOnboardingScript,
};
pub use tincenc::{
    decrypt_bytes_tincenc, decrypt_bytes_tincenc1, decrypt_bytes_tincenc_verified,
    decrypt_file_tincenc, decrypt_file_tincenc1, decrypt_file_tincenc_verified,
    decrypt_tincenc3_segment, derive_v2_master_key_async, encrypt_bytes_tincenc1,
    encrypt_bytes_tincenc2, encrypt_bytes_tincenc2_with_iterations, encrypt_bytes_tincenc3,
    encrypt_bytes_tincenc3_with_params, encrypt_file_tincenc1, encrypt_file_tincenc2,
    encrypt_file_tincenc2_with_iterations, encrypt_file_tincenc2_with_sha256,
    encrypt_file_tincenc3, encrypt_file_tincenc3_with_params, encrypt_tincenc3_segment,
    passphrase_fingerprint, pbkdf2_hmac_sha256, random_bytes_16, random_bytes_32, sha256_hex,
    verify_tincenc_file_integrity, Tincenc3Header, TINCENC1_HEADER_LEN, TINCENC1_MAGIC,
    TINCENC1_OVERHEAD, TINCENC2_DEFAULT_ITERATIONS, TINCENC2_HEADER_LEN, TINCENC2_MAGIC,
    TINCENC2_MAX_ITERATIONS, TINCENC2_OVERHEAD, TINCENC3_DEFAULT_MULTIPART_THRESHOLD_BYTES,
    TINCENC3_DEFAULT_SEGMENT_PLAIN_SIZE, TINCENC3_HEADER_LEN, TINCENC3_MAGIC,
    TINCENC3_MAX_SEGMENT_PLAIN_SIZE, TINCENC3_SEG_MAC_DOMAIN, TINCENC_MAC_LEN, TINCENC_NONCE_LEN,
    TINCENC_SALT_LEN,
};
pub use types::*;
pub use zeroize::Zeroizing;

/// Encodes raw bytes using RFC 4648 URL-safe Base64 (`A-Z`, `a-z`, `0-9`, `-`, `_`) without padding.
pub fn encode_base64_url_nopad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let chunks = input.chunks_exact(3);
    let rem = chunks.remainder();
    for c in chunks {
        let n = ((c[0] as usize) << 16) | ((c[1] as usize) << 8) | (c[2] as usize);
        out.push(TABLE[(n >> 18) & 0x3F] as char);
        out.push(TABLE[(n >> 12) & 0x3F] as char);
        out.push(TABLE[(n >> 6) & 0x3F] as char);
        out.push(TABLE[n & 0x3F] as char);
    }
    match rem.len() {
        1 => {
            let n = (rem[0] as usize) << 16;
            out.push(TABLE[(n >> 18) & 0x3F] as char);
            out.push(TABLE[(n >> 12) & 0x3F] as char);
        }
        2 => {
            let n = ((rem[0] as usize) << 16) | ((rem[1] as usize) << 8);
            out.push(TABLE[(n >> 18) & 0x3F] as char);
            out.push(TABLE[(n >> 12) & 0x3F] as char);
            out.push(TABLE[(n >> 6) & 0x3F] as char);
        }
        _ => {}
    }
    out
}

/// Decodes a standard RFC 4648 Base64 string (`A-Z`, `a-z`, `0-9`, `+`, `/`, `=`) into bytes.
pub fn decode_base64_standard(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err(TinctureError::Validation(
            "invalid base64 length (must be a multiple of 4)".to_string(),
        ));
    }

    fn decode_val(b: u8) -> std::result::Result<u8, TinctureError> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(TinctureError::Validation(format!(
                "invalid base64 character '{}'",
                b as char
            ))),
        }
    }

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let chunks = bytes.chunks_exact(4);
    let total_chunks = chunks.len();

    for (idx, chunk) in chunks.enumerate() {
        let is_last = idx + 1 == total_chunks;
        let pad_count = chunk.iter().rev().take_while(|&&b| b == b'=').count();
        if pad_count > 2 || (pad_count > 0 && !is_last) {
            return Err(TinctureError::Validation(
                "invalid base64 padding".to_string(),
            ));
        }

        let v0 = decode_val(chunk[0])?;
        let v1 = decode_val(chunk[1])?;

        match pad_count {
            0 => {
                let v2 = decode_val(chunk[2])?;
                let v3 = decode_val(chunk[3])?;
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
                out.push((v2 << 6) | v3);
            }
            1 => {
                let v2 = decode_val(chunk[2])?;
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
            }
            2 => {
                if chunk[2] != b'=' {
                    return Err(TinctureError::Validation(
                        "invalid base64 padding".to_string(),
                    ));
                }
                out.push((v0 << 2) | (v1 >> 4));
            }
            _ => unreachable!(),
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn path_normalization_and_security() {
        assert_eq!(normalize_virtual_path("").unwrap(), "/");
        assert_eq!(normalize_virtual_path("/").unwrap(), "/");
        assert_eq!(
            normalize_virtual_path("2026-12-Shoot//CamA/./A001.MOV/").unwrap(),
            "/2026-12-Shoot/CamA/A001.MOV"
        );
        assert!(normalize_virtual_path("../etc/passwd").is_err());
        assert!(normalize_virtual_path("/2026-12-Shoot/../../secret").is_err());
        assert!(normalize_virtual_path("/bad\\path").is_err());

        assert_eq!(
            split_parent_and_name("/2026-12-Shoot/A001.MOV").unwrap(),
            Some(("/2026-12-Shoot".to_string(), "A001.MOV".to_string()))
        );
        assert_eq!(
            split_parent_and_name("/A001.MOV").unwrap(),
            Some(("/".to_string(), "A001.MOV".to_string()))
        );
        assert_eq!(split_parent_and_name("/").unwrap(), None);

        assert_eq!(
            ancestor_dir_paths("/2026-12-Shoot/CamA/A001.MOV").unwrap(),
            vec!["/2026-12-Shoot", "/2026-12-Shoot/CamA"]
        );
        assert_eq!(
            relative_pool_disk_path("sp_123", "/2026-12-Shoot/A001.MOV").unwrap(),
            ".tincture_pool/spaces/sp_123/2026-12-Shoot/A001.MOV"
        );
    }

    #[test]
    fn slug_validation_and_manifest_signing() {
        assert_eq!(validate_slug("Client-Shoots_01").unwrap(), "client-shoots_01");
        assert!(validate_slug("-bad").is_err());
        assert!(validate_slug("bad/slug").is_err());

        let manifest = DriveManifest::new(
            "drv-1".to_string(),
            "UUID-APFS-1".to_string(),
            "TinctureFast".to_string(),
            1_700_000_000_000,
        );
        assert!(manifest.verify_signature());
        let toml_text = manifest.to_toml_string().unwrap();
        let parsed = DriveManifest::parse_and_verify_toml(&toml_text).unwrap();
        assert_eq!(parsed.drive_id, "drv-1");

        let tampered_toml = toml_text.replace("TinctureFast", "Tampered").replace("drv-1", "drv-2");
        assert!(DriveManifest::parse_and_verify_toml(&tampered_toml).is_err());

        assert_eq!(encode_base64_url_nopad(b""), "");
        assert_eq!(encode_base64_url_nopad(b"f"), "Zg");
        assert_eq!(encode_base64_url_nopad(b"fo"), "Zm8");
        assert_eq!(encode_base64_url_nopad(b"foo"), "Zm9v");
        assert_eq!(encode_base64_url_nopad(&[0xfb, 0xff, 0xbf]), "-_-_");
    }

    #[tokio::test]
    async fn blake3_tee_writer_streams_and_enforces_quota() {
        let payload = b"Tincture inline cryptographic verification test payload";
        let expected_hash = blake3::hash(payload).to_hex().to_string();

        let mut writer = Blake3TeeWriter::new(Vec::new(), Some(1024));
        writer.write_all(payload).await.unwrap();
        writer.flush().await.unwrap();
        let (buf, hash, written) = writer.into_parts();

        assert_eq!(buf, payload);
        assert_eq!(hash, expected_hash);
        assert_eq!(written, payload.len() as u64);

        // Quota exceeded mid-stream
        let mut limited = Blake3TeeWriter::new(Vec::new(), Some(10));
        let err = limited.write_all(payload).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::StorageFull);
    }

    #[test]
    fn decode_base64_standard_handles_padding_and_invalid_inputs() {
        assert_eq!(decode_base64_standard("").unwrap(), b"");
        assert_eq!(decode_base64_standard("YQ==").unwrap(), b"a");
        assert_eq!(decode_base64_standard("YWI=").unwrap(), b"ab");
        assert_eq!(decode_base64_standard("YWJj").unwrap(), b"abc");
        assert_eq!(
            decode_base64_standard("  c3R1ZGlvOnN1cGVyc2VjcmV0  ").unwrap(),
            b"studio:supersecret"
        );
        assert_eq!(
            decode_base64_standard("dXNlcjpwYXNzOkAxMjM=").unwrap(),
            b"user:pass:@123"
        );

        assert!(decode_base64_standard("abc").is_err());
        assert!(decode_base64_standard("ab=d").is_err());
        assert!(decode_base64_standard("YQ==YQ==").is_err());
        assert!(decode_base64_standard("a===").is_err());
        assert!(decode_base64_standard("ab!d").is_err());
    }

    #[tokio::test]
    async fn quick_blake3_small_boundary_and_large_window_sampling() {
        // Empty and <= 192 KiB hash the exact full payload prefixed with size.to_le_bytes()
        for len in [0usize, 1024, QUICK_BLAKE3_FULL_LIMIT_BYTES] {
            let mut payload = vec![0xABu8; len];
            if len > 0 {
                payload[len / 2] = 0xCD;
            }
            let mut manual = blake3::Hasher::new();
            manual.update(&(len as u64).to_le_bytes());
            manual.update(&payload);
            let expected = manual.finalize().to_hex().to_string();
            assert_eq!(quick_blake3_bytes(&payload), expected);

            let tmp = tempfile::TempDir::new().unwrap();
            let path = tmp.path().join(format!("small_{len}.bin"));
            tokio::fs::write(&path, &payload).await.unwrap();
            let (file_quick, file_size) = hash_file_quick_blake3(&path).await.unwrap();
            assert_eq!(file_size, len as u64);
            assert_eq!(file_quick, expected);
        }

        // > 192 KiB (both 192 KiB + 1 and 1 MiB) samples head, mid, tail 64 KiB windows
        for len in [QUICK_BLAKE3_FULL_LIMIT_BYTES + 1, 1024 * 1024] {
            let mut payload = vec![0x11u8; len];
            let w = QUICK_BLAKE3_WINDOW_BYTES;
            let mid_start = (len / 2).saturating_sub(32 * 1024);
            let tail_start = len - w;
            payload[0] = 0x22;
            payload[mid_start + 123] = 0x33;
            payload[tail_start + w - 1] = 0x44;

            let mut manual = blake3::Hasher::new();
            manual.update(&(len as u64).to_le_bytes());
            manual.update(&payload[..w]);
            manual.update(&payload[mid_start..mid_start + w]);
            manual.update(&payload[tail_start..tail_start + w]);
            let expected = manual.finalize().to_hex().to_string();

            assert_eq!(quick_blake3_bytes(&payload), expected);

            let tmp = tempfile::TempDir::new().unwrap();
            let path = tmp.path().join(format!("large_{len}.bin"));
            tokio::fs::write(&path, &payload).await.unwrap();
            let (file_quick, file_size) = hash_file_quick_blake3(&path).await.unwrap();
            assert_eq!(file_size, len as u64);
            assert_eq!(file_quick, expected);

            // A byte flip strictly between head and mid windows leaves quick_blake3 unchanged
            // while full BLAKE3 changes (this is why Safe Cleanup requires full BLAKE3!).
            if len == 1024 * 1024 {
                let mut mutated = payload.clone();
                let gap_idx = w + 1024;
                assert!(gap_idx < mid_start);
                mutated[gap_idx] ^= 0xFF;
                assert_eq!(quick_blake3_bytes(&mutated), expected);
                assert_ne!(hash_bytes_blake3(&mutated), hash_bytes_blake3(&payload));
            }
        }
    }
}
