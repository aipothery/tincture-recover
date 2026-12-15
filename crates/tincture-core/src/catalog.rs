//! MIT open-core offsite catalog manifest (`catalog-latest.jsonl.tenc`) codec for
//! standalone `tincture-recover` cold-start tree restoration without `tincture.db`.

use crate::error::{Result, TinctureError};
use crate::path::{normalize_virtual_path, validate_slug};
use crate::tincenc::{
    decrypt_bytes_tincenc, encrypt_bytes_tincenc3_with_params, TINCENC2_DEFAULT_ITERATIONS,
    TINCENC3_DEFAULT_SEGMENT_PLAIN_SIZE,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Relative path of the encrypted offsite catalog manifest on `local_vault`, `s3`/`r2`/`b2`, and `gdrive`.
pub const OFFSITE_CATALOG_REL_PATH: &str = ".tincture_manifest/catalog-latest.jsonl.tenc";

/// Single active file entry persisted inside `.tincture_manifest/catalog-latest.jsonl.tenc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OffsiteCatalogEntry {
    pub node_id: String,
    pub space_id: String,
    pub space_slug: String,
    pub virtual_path: String,
    pub size_bytes: i64,
    pub blake3_hash: String,
    #[serde(default)]
    pub quick_blake3: Option<String>,
    pub mtime_unix_ms: i64,
}

impl OffsiteCatalogEntry {
    /// Returns the deterministic object key `<space_id>/<node_id>.tenc` used across offsite targets.
    pub fn remote_object_key(&self) -> String {
        format!("{}/{}.tenc", self.space_id, self.node_id)
    }
}

/// Encodes `entries` as UTF-8 JSON Lines (one compact JSON object per line, `\n`-terminated).
pub fn encode_offsite_catalog_jsonl(entries: &[OffsiteCatalogEntry]) -> Result<Vec<u8>> {
    let mut out = String::new();
    for entry in entries {
        if entry.node_id.trim().is_empty()
            || entry.space_id.trim().is_empty()
            || entry.blake3_hash.trim().is_empty()
        {
            return Err(TinctureError::Validation(
                "offsite catalog entry requires non-empty node_id, space_id, and blake3_hash"
                    .to_string(),
            ));
        }
        let _ = validate_slug(&entry.space_slug)?;
        let _ = normalize_virtual_path(&entry.virtual_path)?;
        let line = serde_json::to_string(entry)
            .map_err(|e| TinctureError::Serialization(format!("catalog jsonl encode: {e}")))?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out.into_bytes())
}

/// Decodes UTF-8 JSON Lines into validated [`OffsiteCatalogEntry`] items (normalizing `virtual_path`
/// and rejecting path-traversal segments).
pub fn decode_offsite_catalog_jsonl(bytes: &[u8]) -> Result<Vec<OffsiteCatalogEntry>> {
    let text = std::str::from_utf8(bytes)
        .map_err(|e| TinctureError::Serialization(format!("catalog jsonl invalid UTF-8: {e}")))?;
    let mut entries = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut entry: OffsiteCatalogEntry = serde_json::from_str(line).map_err(|e| {
            TinctureError::Serialization(format!(
                "catalog jsonl parse error on line {}: {e}",
                idx + 1
            ))
        })?;
        if entry.node_id.trim().is_empty()
            || entry.space_id.trim().is_empty()
            || entry.blake3_hash.trim().is_empty()
        {
            return Err(TinctureError::Validation(format!(
                "catalog entry line {} missing node_id, space_id, or blake3_hash",
                idx + 1
            )));
        }
        entry.space_slug = validate_slug(&entry.space_slug)?;
        entry.virtual_path = normalize_virtual_path(&entry.virtual_path)?;
        if entry.size_bytes < 0 {
            return Err(TinctureError::Validation(format!(
                "catalog entry line {} has negative size_bytes {}",
                idx + 1,
                entry.size_bytes
            )));
        }
        entries.push(entry);
    }
    Ok(entries)
}

/// Encodes `entries` as JSONL and seals them inside a `TINCENC3` envelope with explicit PBKDF2
/// `iterations` and `segment_plain_size`.
pub fn encrypt_offsite_catalog_tincenc3_with_params(
    entries: &[OffsiteCatalogEntry],
    passphrase: &str,
    iterations: u32,
    segment_plain_size: u32,
) -> Result<Vec<u8>> {
    let jsonl = encode_offsite_catalog_jsonl(entries)?;
    encrypt_bytes_tincenc3_with_params(&jsonl, passphrase, iterations, segment_plain_size)
}

/// Encodes `entries` as JSONL and seals them inside a default `TINCENC3` envelope.
pub fn encrypt_offsite_catalog_tincenc3(
    entries: &[OffsiteCatalogEntry],
    passphrase: &str,
) -> Result<Vec<u8>> {
    encrypt_offsite_catalog_tincenc3_with_params(
        entries,
        passphrase,
        TINCENC2_DEFAULT_ITERATIONS,
        TINCENC3_DEFAULT_SEGMENT_PLAIN_SIZE,
    )
}

/// Verifies the `TINCENC` MAC(s), decrypts `encrypted_bytes`, and parses JSONL catalog entries.
pub fn decrypt_offsite_catalog_tincenc(
    encrypted_bytes: &[u8],
    passphrase: &str,
) -> Result<Vec<OffsiteCatalogEntry>> {
    let plain = decrypt_bytes_tincenc(encrypted_bytes, passphrase)?;
    decode_offsite_catalog_jsonl(&plain)
}

/// Reads an encrypted `catalog-latest.jsonl.tenc` file from disk, verifies its MAC(s), decrypts,
/// and returns parsed [`OffsiteCatalogEntry`] items (requires zero SQLite DB or host master key).
pub async fn decrypt_offsite_catalog_file(
    encrypted_catalog_path: &Path,
    passphrase: &str,
) -> Result<Vec<OffsiteCatalogEntry>> {
    let encrypted = tokio::fs::read(encrypted_catalog_path).await?;
    decrypt_offsite_catalog_tincenc(&encrypted, passphrase)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tincenc::TINCENC3_MAGIC;
    use tempfile::TempDir;

    #[tokio::test]
    async fn offsite_catalog_jsonl_and_tincenc3_file_roundtrip_without_db() {
        let entries = vec![
            OffsiteCatalogEntry {
                node_id: "node-001".to_string(),
                space_id: "sp-001".to_string(),
                space_slug: "dailies".to_string(),
                virtual_path: "/Day1/A001.MOV".to_string(),
                size_bytes: 1_048_576,
                blake3_hash: "a".repeat(64),
                quick_blake3: Some("b".repeat(64)),
                mtime_unix_ms: 1_700_000_000_123,
            },
            OffsiteCatalogEntry {
                node_id: "node-002".to_string(),
                space_id: "sp-002".to_string(),
                space_slug: "masters".to_string(),
                virtual_path: "/REEL01.ARI".to_string(),
                size_bytes: 4096,
                blake3_hash: "c".repeat(64),
                quick_blake3: None,
                mtime_unix_ms: 1_700_000_009_999,
            },
        ];

        let jsonl = encode_offsite_catalog_jsonl(&entries).unwrap();
        let decoded = decode_offsite_catalog_jsonl(&jsonl).unwrap();
        assert_eq!(decoded, entries);

        let sealed = encrypt_offsite_catalog_tincenc3_with_params(&entries, "cold-start-pw", 32, 512)
            .unwrap();
        assert!(sealed.starts_with(TINCENC3_MAGIC));
        assert_eq!(
            decrypt_offsite_catalog_tincenc(&sealed, "cold-start-pw").unwrap(),
            entries
        );
        assert!(decrypt_offsite_catalog_tincenc(&sealed, "wrong-pw").is_err());

        let tmp = TempDir::new().unwrap();
        let catalog_path = tmp.path().join("catalog-latest.jsonl.tenc");
        tokio::fs::write(&catalog_path, &sealed).await.unwrap();
        let from_file = decrypt_offsite_catalog_file(&catalog_path, "cold-start-pw")
            .await
            .unwrap();
        assert_eq!(from_file, entries);
    }

    #[test]
    fn decode_rejects_path_traversal_and_invalid_slug() {
        let bad_path = serde_json::json!({
            "node_id": "n1",
            "space_id": "s1",
            "space_slug": "dailies",
            "virtual_path": "/../../etc/passwd",
            "size_bytes": 10,
            "blake3_hash": "d".repeat(64),
            "quick_blake3": null,
            "mtime_unix_ms": 1234
        })
        .to_string();
        assert!(decode_offsite_catalog_jsonl(bad_path.as_bytes()).is_err());

        let bad_slug = serde_json::json!({
            "node_id": "n1",
            "space_id": "s1",
            "space_slug": "../bad",
            "virtual_path": "/ok.mov",
            "size_bytes": 10,
            "blake3_hash": "d".repeat(64),
            "quick_blake3": null,
            "mtime_unix_ms": 1234
        })
        .to_string();
        assert!(decode_offsite_catalog_jsonl(bad_slug.as_bytes()).is_err());
    }
}
