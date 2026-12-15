//! Pure-Rust codecs and strict hint validators for portable `.tincture_pool/catalog.json`
//! and untrusted `.tincture_pool/roaming_journal.jsonl` pool-drive roaming reconciliation logs.

use crate::error::{Result, TinctureError};
use crate::path::{normalize_virtual_path, validate_slug};
use crate::types::{RoamingJournalOperation, POOL_DIR_NAME, TRASH_DIR_NAME};
use ring::hmac::{self, HMAC_SHA256};
use serde::{Deserialize, Serialize};

/// Relative path of the portable pool drive catalog snapshot inside an adopted APFS drive.
pub const POOL_CATALOG_REL_PATH: &str = ".tincture_pool/catalog.json";

/// Relative path of the roaming mutation hint journal inside an adopted APFS drive.
pub const ROAMING_JOURNAL_REL_PATH: &str = ".tincture_pool/roaming_journal.jsonl";

fn default_one() -> i64 {
    1
}

fn default_schema_version() -> u32 {
    1
}

/// Single file entry recorded inside `<mount>/.tincture_pool/catalog.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolCatalogFileEntry {
    pub node_id: String,
    pub space_id: String,
    pub space_slug: String,
    pub virtual_path: String,
    pub size_bytes: i64,
    pub blake3_hash: String,
    #[serde(default)]
    pub quick_blake3: Option<String>,
    #[serde(default = "default_one")]
    pub version_seq: i64,
    #[serde(default)]
    pub origin_device_id: Option<String>,
    pub mtime_unix_ms: i64,
}

/// Portable drive-local catalog snapshot persisted at `.tincture_pool/catalog.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolCatalogSnapshot {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub drive_id: String,
    pub volume_uuid: String,
    pub label: String,
    pub generated_at: i64,
    #[serde(default)]
    pub entries: Vec<PoolCatalogFileEntry>,
}

/// Validates and normalizes an untrusted roaming virtual path, rejecting UNC prefixes,
/// Windows drive-letter paths, NUL/backslashes, traversal (`..`), `/`, and reserved pool dirs.
pub fn validate_roaming_virtual_path(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(TinctureError::InvalidPath(
            "roaming path contains NUL byte".to_string(),
        ));
    }
    if raw.contains('\\') {
        return Err(TinctureError::InvalidPath(
            "backslashes and UNC paths are forbidden in roaming paths".to_string(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.starts_with("//") {
        return Err(TinctureError::InvalidPath(format!(
            "UNC path prefix '//' is forbidden in roaming paths: '{raw}'"
        )));
    }
    let b = trimmed.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return Err(TinctureError::InvalidPath(format!(
            "Windows drive prefix is forbidden in roaming paths: '{raw}'"
        )));
    }

    let norm = normalize_virtual_path(trimmed)?;
    if norm == "/" {
        return Err(TinctureError::InvalidPath(
            "roaming file virtual_path must not be '/'".to_string(),
        ));
    }
    for seg in norm.trim_start_matches('/').split('/') {
        if seg.eq_ignore_ascii_case(POOL_DIR_NAME)
            || seg.eq_ignore_ascii_case(TRASH_DIR_NAME)
            || seg.eq_ignore_ascii_case(".fake_drive.toml")
        {
            return Err(TinctureError::InvalidPath(format!(
                "reserved internal path segment '{seg}' is forbidden in roaming paths"
            )));
        }
    }
    Ok(norm)
}

/// Validates an untrusted relative disk path hint on a returning `POOL` drive.
pub fn validate_roaming_relative_disk_path(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(TinctureError::InvalidPath(
            "roaming disk path contains NUL byte".to_string(),
        ));
    }
    if raw.contains('\\') {
        return Err(TinctureError::InvalidPath(
            "backslashes are forbidden in roaming disk paths".to_string(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') {
        return Err(TinctureError::InvalidPath(format!(
            "roaming disk path must be relative (no leading '/' or '//'): '{raw}'"
        )));
    }
    let b = trimmed.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return Err(TinctureError::InvalidPath(format!(
            "Windows drive prefix is forbidden in roaming disk path: '{raw}'"
        )));
    }

    let mut clean = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            return Err(TinctureError::InvalidPath(format!(
                "empty or '.' segment is forbidden in roaming disk path: '{raw}'"
            )));
        }
        if seg == ".." {
            return Err(TinctureError::InvalidPath(format!(
                "traversal '..' is forbidden in roaming disk path: '{raw}'"
            )));
        }
        if seg.eq_ignore_ascii_case(TRASH_DIR_NAME)
            || seg.eq_ignore_ascii_case(".fake_drive.toml")
        {
            return Err(TinctureError::InvalidPath(format!(
                "reserved segment '{seg}' is forbidden in roaming disk path"
            )));
        }
        clean.push(seg);
    }

    if clean.len() < 4
        || !clean[0].eq_ignore_ascii_case(POOL_DIR_NAME)
        || clean[1] != "spaces"
        || clean[2].is_empty()
    {
        return Err(TinctureError::InvalidPath(format!(
            "roaming disk path '{raw}' must target a file inside '{POOL_DIR_NAME}/spaces/<space_id>/...'"
        )));
    }

    Ok(clean.join("/"))
}

/// Encodes and validates a [`PoolCatalogSnapshot`] as compact pretty JSON.
pub fn encode_pool_catalog_json(snapshot: &PoolCatalogSnapshot) -> Result<Vec<u8>> {
    let mut validated = snapshot.clone();
    if validated.drive_id.trim().is_empty() || validated.volume_uuid.trim().is_empty() {
        return Err(TinctureError::Validation(
            "pool catalog snapshot requires non-empty drive_id and volume_uuid".to_string(),
        ));
    }
    for entry in &mut validated.entries {
        if entry.node_id.trim().is_empty()
            || entry.space_id.trim().is_empty()
            || entry.blake3_hash.trim().is_empty()
        {
            return Err(TinctureError::Validation(
                "pool catalog entry requires non-empty node_id, space_id, and blake3_hash"
                    .to_string(),
            ));
        }
        entry.space_slug = validate_slug(&entry.space_slug)?;
        entry.virtual_path = validate_roaming_virtual_path(&entry.virtual_path)?;
        if entry.size_bytes < 0 {
            return Err(TinctureError::Validation(format!(
                "pool catalog entry '{}' has negative size_bytes {}",
                entry.virtual_path, entry.size_bytes
            )));
        }
        if entry.version_seq < 1 {
            return Err(TinctureError::Validation(format!(
                "pool catalog entry '{}' has invalid version_seq {}",
                entry.virtual_path, entry.version_seq
            )));
        }
    }
    serde_json::to_vec_pretty(&validated)
        .map_err(|e| TinctureError::Serialization(format!("pool catalog json encode: {e}")))
}

/// Decodes and validates a [`PoolCatalogSnapshot`] from `.tincture_pool/catalog.json` bytes.
pub fn decode_pool_catalog_json(bytes: &[u8]) -> Result<PoolCatalogSnapshot> {
    let mut snapshot: PoolCatalogSnapshot = serde_json::from_slice(bytes)
        .map_err(|e| TinctureError::Serialization(format!("pool catalog json decode: {e}")))?;
    if snapshot.drive_id.trim().is_empty() || snapshot.volume_uuid.trim().is_empty() {
        return Err(TinctureError::Validation(
            "pool catalog snapshot missing drive_id or volume_uuid".to_string(),
        ));
    }
    for entry in &mut snapshot.entries {
        if entry.node_id.trim().is_empty()
            || entry.space_id.trim().is_empty()
            || entry.blake3_hash.trim().is_empty()
        {
            return Err(TinctureError::Validation(
                "pool catalog entry missing node_id, space_id, or blake3_hash".to_string(),
            ));
        }
        entry.space_slug = validate_slug(&entry.space_slug)?;
        entry.virtual_path = validate_roaming_virtual_path(&entry.virtual_path)?;
        if entry.size_bytes < 0 || entry.version_seq < 1 {
            return Err(TinctureError::Validation(format!(
                "pool catalog entry '{}' has invalid size_bytes or version_seq",
                entry.virtual_path
            )));
        }
    }
    Ok(snapshot)
}

/// Untrusted roaming mutation hint persisted in `<mount>/.tincture_pool/roaming_journal.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoamingJournalEntry {
    pub entry_id: String,
    pub space_id: String,
    pub space_slug: String,
    pub operation: RoamingJournalOperation,
    pub virtual_path: String,
    #[serde(default)]
    pub previous_virtual_path: Option<String>,
    #[serde(default)]
    pub relative_disk_path: Option<String>,
    #[serde(default)]
    pub base_blake3: Option<String>,
    #[serde(default)]
    pub new_blake3: Option<String>,
    #[serde(default)]
    pub size_bytes: Option<i64>,
    pub origin_device_id: String,
    #[serde(default = "default_one")]
    pub version_seq: i64,
    pub timestamp_ms: i64,
    #[serde(default)]
    pub hmac_hex: Option<String>,
}

impl RoamingJournalEntry {
    fn canonical_hmac_payload(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        for part in [
            self.entry_id.as_str(),
            self.space_id.as_str(),
            self.space_slug.as_str(),
            self.operation.as_str(),
            self.virtual_path.as_str(),
            self.previous_virtual_path.as_deref().unwrap_or(""),
            self.relative_disk_path.as_deref().unwrap_or(""),
            self.base_blake3.as_deref().unwrap_or(""),
            self.new_blake3.as_deref().unwrap_or(""),
            &self.size_bytes.map(|v| v.to_string()).unwrap_or_default(),
            self.origin_device_id.as_str(),
            &self.version_seq.to_string(),
            &self.timestamp_ms.to_string(),
        ] {
            buf.extend_from_slice(&(part.len() as u32).to_le_bytes());
            buf.extend_from_slice(part.as_bytes());
        }
        buf
    }

    /// Computes optional studio HMAC-SHA256 hex signature over canonical journal fields.
    pub fn compute_studio_hmac_hex(&self, studio_secret: &[u8]) -> String {
        let key = hmac::Key::new(HMAC_SHA256, studio_secret);
        let tag = hmac::sign(&key, &self.canonical_hmac_payload());
        hex::encode(tag.as_ref())
    }

    /// Verifies `self.hmac_hex` against `studio_secret` in constant time.
    pub fn verify_studio_hmac(&self, studio_secret: &[u8]) -> Result<()> {
        let Some(ref sig_hex) = self.hmac_hex else {
            return Err(TinctureError::Unauthorized(
                "roaming journal entry missing hmac_hex".to_string(),
            ));
        };
        let sig_bytes = hex::decode(sig_hex.trim())
            .map_err(|e| TinctureError::Validation(format!("invalid hmac_hex: {e}")))?;
        let key = hmac::Key::new(HMAC_SHA256, studio_secret);
        hmac::verify(&key, &self.canonical_hmac_payload(), &sig_bytes).map_err(|_| {
            TinctureError::Unauthorized("roaming journal studio HMAC verification failed".to_string())
        })
    }
}

fn validate_journal_entry(mut entry: RoamingJournalEntry, line_num: usize) -> Result<RoamingJournalEntry> {
    if entry.entry_id.trim().is_empty()
        || entry.space_id.trim().is_empty()
        || entry.origin_device_id.trim().is_empty()
    {
        return Err(TinctureError::Validation(format!(
            "roaming journal line {line_num} missing entry_id, space_id, or origin_device_id"
        )));
    }
    if entry.space_id.contains('/') || entry.space_id.contains("..") {
        return Err(TinctureError::InvalidPath(format!(
            "roaming journal line {line_num} has invalid space_id"
        )));
    }
    entry.entry_id = entry.entry_id.trim().to_string();
    entry.space_id = entry.space_id.trim().to_string();
    entry.origin_device_id = entry.origin_device_id.trim().to_string();
    entry.space_slug = validate_slug(&entry.space_slug)?;
    entry.virtual_path = validate_roaming_virtual_path(&entry.virtual_path)?;

    if let Some(ref prev) = entry.previous_virtual_path {
        entry.previous_virtual_path = Some(validate_roaming_virtual_path(prev)?);
    } else if entry.operation == RoamingJournalOperation::Rename {
        return Err(TinctureError::Validation(format!(
            "roaming journal line {line_num} RENAME requires previous_virtual_path"
        )));
    }

    if let Some(ref rel) = entry.relative_disk_path {
        let validated_rel = validate_roaming_relative_disk_path(rel)?;
        let expected_prefix = format!("{POOL_DIR_NAME}/spaces/{}/", entry.space_id);
        if !validated_rel.starts_with(&expected_prefix) {
            return Err(TinctureError::InvalidPath(format!(
                "roaming journal line {line_num} relative_disk_path '{validated_rel}' escapes space '{}'",
                entry.space_id
            )));
        }
        entry.relative_disk_path = Some(validated_rel);
    }

    if let Some(sz) = entry.size_bytes {
        if sz < 0 {
            return Err(TinctureError::Validation(format!(
                "roaming journal line {line_num} has negative size_bytes {sz}"
            )));
        }
    }
    if entry.version_seq < 1 {
        return Err(TinctureError::Validation(format!(
            "roaming journal line {line_num} has invalid version_seq {}",
            entry.version_seq
        )));
    }

    Ok(entry)
}

/// Encodes validated [`RoamingJournalEntry`] items as UTF-8 JSON Lines.
pub fn encode_roaming_journal_jsonl(entries: &[RoamingJournalEntry]) -> Result<Vec<u8>> {
    let mut out = String::new();
    for (idx, entry) in entries.iter().enumerate() {
        let validated = validate_journal_entry(entry.clone(), idx + 1)?;
        let line = serde_json::to_string(&validated)
            .map_err(|e| TinctureError::Serialization(format!("roaming journal encode: {e}")))?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out.into_bytes())
}

/// Strictly parses and validates all lines of `.tincture_pool/roaming_journal.jsonl`.
pub fn decode_roaming_journal_jsonl(bytes: &[u8]) -> Result<Vec<RoamingJournalEntry>> {
    let parsed = parse_roaming_journal_jsonl_lenient(bytes, None);
    let mut out = Vec::with_capacity(parsed.len());
    for res in parsed {
        out.push(res?);
    }
    Ok(out)
}

/// Parses `.tincture_pool/roaming_journal.jsonl` line-by-line, returning per-line validation
/// `Result`s so invalid/malicious lines can be rejected individually without skipping valid ones.
pub fn parse_roaming_journal_jsonl_lenient(
    bytes: &[u8],
    studio_hmac_secret: Option<&[u8]>,
) -> Vec<Result<RoamingJournalEntry>> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return vec![Err(TinctureError::Serialization(
            "roaming journal contains invalid UTF-8".to_string(),
        ))];
    };

    let mut results = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let line_num = idx + 1;
        let parsed: Result<RoamingJournalEntry> = serde_json::from_str::<RoamingJournalEntry>(line)
            .map_err(|e| {
                TinctureError::Serialization(format!(
                    "roaming journal JSON parse error on line {line_num}: {e}"
                ))
            })
            .and_then(|entry| validate_journal_entry(entry, line_num))
            .and_then(|entry| {
                if let Some(secret) = studio_hmac_secret {
                    entry.verify_studio_hmac(secret)?;
                }
                Ok(entry)
            });
        results.push(parsed);
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_catalog_json_roundtrip_and_validation() {
        let snap = PoolCatalogSnapshot {
            schema_version: 1,
            drive_id: "drv-1".to_string(),
            volume_uuid: "UUID-1".to_string(),
            label: "ProSSD".to_string(),
            generated_at: 1_700_000_000_000,
            entries: vec![PoolCatalogFileEntry {
                node_id: "n-1".to_string(),
                space_id: "sp-1".to_string(),
                space_slug: "dailies".to_string(),
                virtual_path: "/Day1/A001.MOV".to_string(),
                size_bytes: 4096,
                blake3_hash: "a".repeat(64),
                quick_blake3: Some("b".repeat(64)),
                version_seq: 3,
                origin_device_id: Some("mbp-m4".to_string()),
                mtime_unix_ms: 1_700_000_000_100,
            }],
        };

        let bytes = encode_pool_catalog_json(&snap).unwrap();
        let decoded = decode_pool_catalog_json(&bytes).unwrap();
        assert_eq!(decoded, snap);
    }

    #[test]
    fn roaming_journal_rejects_traversal_unc_and_reserved_paths_and_verifies_hmac() {
        let mut entry = RoamingJournalEntry {
            entry_id: "je-1".to_string(),
            space_id: "sp-1".to_string(),
            space_slug: "dailies".to_string(),
            operation: RoamingJournalOperation::Modify,
            virtual_path: "/Day1/CLIP.MOV".to_string(),
            previous_virtual_path: None,
            relative_disk_path: Some(".tincture_pool/spaces/sp-1/Day1/CLIP.MOV".to_string()),
            base_blake3: Some("0".repeat(64)),
            new_blake3: Some("1".repeat(64)),
            size_bytes: Some(1024),
            origin_device_id: "macbook-pro-1".to_string(),
            version_seq: 2,
            timestamp_ms: 1_700_000_000_500,
            hmac_hex: None,
        };
        let secret = b"studio-shared-hmac-secret";
        entry.hmac_hex = Some(entry.compute_studio_hmac_hex(secret));

        let encoded = encode_roaming_journal_jsonl(&[entry.clone()]).unwrap();
        let parsed = parse_roaming_journal_jsonl_lenient(&encoded, Some(secret));
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].as_ref().unwrap(), &entry);

        // Wrong HMAC fails
        let bad_hmac = parse_roaming_journal_jsonl_lenient(&encoded, Some(b"wrong-secret"));
        assert!(bad_hmac[0].is_err());

        // Reject traversal, UNC, backslashes, .tincture_pool, .tincture_trash
        for bad_vpath in [
            "/../../etc/passwd",
            "//evil-smb-server/share/file.mov",
            "\\\\evil\\share\\file.mov",
            "C:/Windows/win.ini",
            "/.tincture_pool/drive.toml",
            "/.tincture_trash/secret.mov",
            "/",
        ] {
            assert!(
                validate_roaming_virtual_path(bad_vpath).is_err(),
                "expected rejection for '{bad_vpath}'"
            );
        }
        for bad_rel in [
            "../etc/passwd",
            "/abs/path",
            "//server/share/a",
            "a\\b",
            "C:foo",
            ".tincture_trash/x",
            ".tincture_pool/drive.toml",
            ".tincture_pool/roaming_journal.jsonl",
            ".tincture_pool/catalog.json",
            ".tincture_pool/snapshots/snap.db",
            ".tincture_pool/meta_snapshots/snap.db",
            ".tincture_pool/spaces/sp-1",
            "unrelated/file.mov",
        ] {
            assert!(
                validate_roaming_relative_disk_path(bad_rel).is_err(),
                "expected rejection for '{bad_rel}'"
            );
        }

        // Cross-space relative_disk_path inside roaming_journal.jsonl must be rejected!
        let mut cross_space = entry.clone();
        cross_space.hmac_hex = None;
        cross_space.relative_disk_path =
            Some(".tincture_pool/spaces/other-space/Day1/CLIP.MOV".to_string());
        let cross_line = serde_json::to_vec(&cross_space).unwrap();
        let cross_res = parse_roaming_journal_jsonl_lenient(&cross_line, None);
        assert_eq!(cross_res.len(), 1);
        assert!(cross_res[0].is_err());

        for bad_pool_rel in [
            ".tincture_pool/drive.toml",
            ".tincture_pool/roaming_journal.jsonl",
        ] {
            let mut bad_entry = entry.clone();
            bad_entry.hmac_hex = None;
            bad_entry.relative_disk_path = Some(bad_pool_rel.to_string());
            let bad_line = serde_json::to_vec(&bad_entry).unwrap();
            let bad_res = parse_roaming_journal_jsonl_lenient(&bad_line, None);
            assert!(bad_res[0].is_err());
        }
    }
}
