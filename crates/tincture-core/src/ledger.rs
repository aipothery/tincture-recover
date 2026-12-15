//! MIT open-core multi-device encrypted offline verification ledger (`ledger-latest.jsonl.tenc`)
//! codec enabling Safe-to-Delete verification on offline machines via `TINCENC3`.

use crate::error::{Result, TinctureError};
use crate::path::{normalize_virtual_path, validate_slug};
use crate::tincenc::{
    decrypt_bytes_tincenc, encrypt_bytes_tincenc3_with_params, TINCENC2_DEFAULT_ITERATIONS,
    TINCENC3_DEFAULT_SEGMENT_PLAIN_SIZE,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Relative path of the encrypted multi-device offline verification ledger on offsite targets.
pub const OFFSITE_LEDGER_REL_PATH: &str = ".tincture_manifest/ledger-latest.jsonl.tenc";

fn default_one() -> i64 {
    1
}

fn default_true() -> bool {
    true
}

/// Single verified durable file entry persisted in `.tincture_manifest/ledger-latest.jsonl.tenc`
/// and `offline_ledger_entries`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineLedgerEntry {
    pub blake3_hash: String,
    #[serde(default)]
    pub quick_blake3: Option<String>,
    pub size_bytes: i64,
    pub space_slug: String,
    pub virtual_path: String,
    pub origin_device_id: String,
    #[serde(default = "default_one")]
    pub version_seq: i64,
    pub verified_at: i64,
    #[serde(default = "default_true")]
    pub durable: bool,
}

fn validate_ledger_entry(entry: &mut OfflineLedgerEntry, line_hint: Option<usize>) -> Result<()> {
    let ctx = line_hint
        .map(|n| format!(" on line {n}"))
        .unwrap_or_default();

    if entry.blake3_hash.trim().is_empty() || entry.blake3_hash.chars().any(char::is_whitespace) {
        return Err(TinctureError::Validation(format!(
            "offline ledger entry{ctx} has invalid blake3_hash"
        )));
    }
    entry.blake3_hash = entry.blake3_hash.trim().to_string();

    if entry.origin_device_id.trim().is_empty() {
        return Err(TinctureError::Validation(format!(
            "offline ledger entry{ctx} requires non-empty origin_device_id"
        )));
    }
    entry.origin_device_id = entry.origin_device_id.trim().to_string();

    if let Some(ref qh) = entry.quick_blake3 {
        let trimmed = qh.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
            return Err(TinctureError::Validation(format!(
                "offline ledger entry{ctx} has invalid quick_blake3"
            )));
        }
        entry.quick_blake3 = Some(trimmed.to_string());
    }

    entry.space_slug = validate_slug(&entry.space_slug)?;
    entry.virtual_path = normalize_virtual_path(&entry.virtual_path)?;
    if entry.virtual_path == "/" {
        return Err(TinctureError::InvalidPath(format!(
            "offline ledger entry{ctx} virtual_path must not be '/'"
        )));
    }
    if entry.size_bytes < 0 {
        return Err(TinctureError::Validation(format!(
            "offline ledger entry{ctx} has negative size_bytes {}",
            entry.size_bytes
        )));
    }
    if entry.version_seq < 1 {
        return Err(TinctureError::Validation(format!(
            "offline ledger entry{ctx} has invalid version_seq {}",
            entry.version_seq
        )));
    }
    Ok(())
}

/// Encodes `entries` as UTF-8 JSON Lines (one validated compact JSON object per line).
pub fn encode_offline_ledger_jsonl(entries: &[OfflineLedgerEntry]) -> Result<Vec<u8>> {
    let mut out = String::new();
    for entry in entries {
        let mut cloned = entry.clone();
        validate_ledger_entry(&mut cloned, None)?;
        let line = serde_json::to_string(&cloned)
            .map_err(|e| TinctureError::Serialization(format!("ledger jsonl encode: {e}")))?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out.into_bytes())
}

/// Decodes UTF-8 JSON Lines into validated [`OfflineLedgerEntry`] items.
pub fn decode_offline_ledger_jsonl(bytes: &[u8]) -> Result<Vec<OfflineLedgerEntry>> {
    let text = std::str::from_utf8(bytes)
        .map_err(|e| TinctureError::Serialization(format!("ledger jsonl invalid UTF-8: {e}")))?;
    let mut entries = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut entry: OfflineLedgerEntry = serde_json::from_str(line).map_err(|e| {
            TinctureError::Serialization(format!(
                "ledger jsonl parse error on line {}: {e}",
                idx + 1
            ))
        })?;
        validate_ledger_entry(&mut entry, Some(idx + 1))?;
        entries.push(entry);
    }
    Ok(entries)
}

/// Encodes `entries` as JSONL and seals them inside a `TINCENC3` envelope with explicit parameters.
pub fn encrypt_offline_ledger_tincenc3_with_params(
    entries: &[OfflineLedgerEntry],
    passphrase: &str,
    iterations: u32,
    segment_plain_size: u32,
) -> Result<Vec<u8>> {
    let jsonl = encode_offline_ledger_jsonl(entries)?;
    encrypt_bytes_tincenc3_with_params(&jsonl, passphrase, iterations, segment_plain_size)
}

/// Encodes `entries` as JSONL and seals them inside a default `TINCENC3` envelope.
pub fn encrypt_offline_ledger_tincenc3(
    entries: &[OfflineLedgerEntry],
    passphrase: &str,
) -> Result<Vec<u8>> {
    encrypt_offline_ledger_tincenc3_with_params(
        entries,
        passphrase,
        TINCENC2_DEFAULT_ITERATIONS,
        TINCENC3_DEFAULT_SEGMENT_PLAIN_SIZE,
    )
}

/// Verifies `TINCENC` MAC(s), decrypts `encrypted_bytes`, and parses validated ledger entries.
pub fn decrypt_offline_ledger_tincenc(
    encrypted_bytes: &[u8],
    passphrase: &str,
) -> Result<Vec<OfflineLedgerEntry>> {
    let plain = decrypt_bytes_tincenc(encrypted_bytes, passphrase)?;
    decode_offline_ledger_jsonl(&plain)
}

/// Reads an encrypted `ledger-latest.jsonl.tenc` file from disk, verifies MAC(s), and decrypts.
pub async fn decrypt_offline_ledger_file(
    encrypted_ledger_path: &Path,
    passphrase: &str,
) -> Result<Vec<OfflineLedgerEntry>> {
    let encrypted = tokio::fs::read(encrypted_ledger_path).await?;
    decrypt_offline_ledger_tincenc(&encrypted, passphrase)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tincenc::TINCENC3_MAGIC;
    use tempfile::TempDir;

    #[tokio::test]
    async fn offline_ledger_jsonl_and_tincenc3_roundtrip_and_validation() {
        let entries = vec![OfflineLedgerEntry {
            blake3_hash: "a".repeat(64),
            quick_blake3: Some("b".repeat(64)),
            size_bytes: 8_388_608,
            space_slug: "dailies".to_string(),
            virtual_path: "/Day1/A001.MOV".to_string(),
            origin_device_id: "mac-studio-a".to_string(),
            version_seq: 2,
            verified_at: 1_700_000_000_000,
            durable: true,
        }];

        let encoded = encode_offline_ledger_jsonl(&entries).unwrap();
        let decoded = decode_offline_ledger_jsonl(&encoded).unwrap();
        assert_eq!(decoded, entries);

        let sealed =
            encrypt_offline_ledger_tincenc3_with_params(&entries, "studio-pw", 32, 512).unwrap();
        assert!(sealed.starts_with(TINCENC3_MAGIC));
        assert_eq!(
            decrypt_offline_ledger_tincenc(&sealed, "studio-pw").unwrap(),
            entries
        );
        assert!(decrypt_offline_ledger_tincenc(&sealed, "wrong-pw").is_err());

        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("ledger-latest.jsonl.tenc");
        tokio::fs::write(&path, &sealed).await.unwrap();
        let from_file = decrypt_offline_ledger_file(&path, "studio-pw").await.unwrap();
        assert_eq!(from_file, entries);

        let bad_path = serde_json::json!({
            "blake3_hash": "a".repeat(64),
            "quick_blake3": null,
            "size_bytes": 100,
            "space_slug": "dailies",
            "virtual_path": "/../../etc/passwd",
            "origin_device_id": "dev-1",
            "version_seq": 1,
            "verified_at": 1000,
            "durable": true
        })
        .to_string();
        assert!(decode_offline_ledger_jsonl(bad_path.as_bytes()).is_err());

        let bad_slug = serde_json::json!({
            "blake3_hash": "a".repeat(64),
            "quick_blake3": null,
            "size_bytes": 100,
            "space_slug": "../bad",
            "virtual_path": "/ok.mov",
            "origin_device_id": "dev-1",
            "version_seq": 1,
            "verified_at": 1000,
            "durable": true
        })
        .to_string();
        assert!(decode_offline_ledger_jsonl(bad_slug.as_bytes()).is_err());
    }
}
