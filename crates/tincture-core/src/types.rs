use crate::error::{Result, TinctureError};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use std::str::FromStr;

pub const DEFAULT_RESERVED_FREE_BYTES: i64 = 53_687_091_200; // 50 GiB
pub const POOL_DIR_NAME: &str = ".tincture_pool";
pub const DRIVE_MANIFEST_NAME: &str = "drive.toml";
pub const SPOTLIGHT_NEVER_INDEX_FILE: &str = ".metadata_never_index";
pub const TRASH_DIR_NAME: &str = ".tincture_trash";

pub fn now_unix_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

macro_rules! string_enum {
    ($name:ident { $($variant:ident => $str:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum $name {
            $(
                #[serde(rename = $str)]
                $variant,
            )+
        }

        impl $name {
            pub fn as_str(&self) -> &'static str {
                match self {
                    $(Self::$variant => $str,)+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = TinctureError;

            fn from_str(s: &str) -> Result<Self> {
                match s {
                    $($str => Ok(Self::$variant),)+
                    other => Err(TinctureError::Validation(format!(
                        "invalid {} value '{}'",
                        stringify!($name),
                        other
                    ))),
                }
            }
        }
    };
}

string_enum!(DriveTier {
    Fast => "FAST",
    Slow => "SLOW",
});

string_enum!(DriveStatus {
    Online => "ONLINE",
    Offline => "OFFLINE",
    Draining => "DRAINING",
});

string_enum!(DriveRole {
    Pool => "POOL",
    TravelCache => "TRAVEL_CACHE",
    ShelfArchive => "SHELF_ARCHIVE",
});

impl Default for DriveRole {
    fn default() -> Self {
        Self::Pool
    }
}

string_enum!(ExternalBackupBadge {
    Saved => "SAVED",
    KeepLocked => "KEEP_LOCKED",
    NotSaved => "NOT_SAVED",
});

fn default_working_folder_rel_path() -> String {
    "Working".to_string()
}

fn default_recent_shield_days() -> i64 {
    90
}

fn default_one() -> i64 {
    1
}

string_enum!(RoamingReconcileStatus {
    Idle => "IDLE",
    Reconciling => "RECONCILING",
    Conflict => "CONFLICT",
});

impl Default for RoamingReconcileStatus {
    fn default() -> Self {
        Self::Idle
    }
}

string_enum!(StorageModeKind {
    CloudOnly => "CLOUD_ONLY",
    FieldOffline1x => "FIELD_OFFLINE_1X",
    FieldPlusCloud2x => "FIELD_PLUS_CLOUD_2X",
    Full321Vault => "FULL_321_VAULT",
    PausedHotspot => "PAUSED_HOTSPOT",
    Reconciling => "RECONCILING",
});

string_enum!(RoamingJournalOperation {
    Add => "ADD",
    Modify => "MODIFY",
    Rename => "RENAME",
    Delete => "DELETE",
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RoamingConflictResolution {
    #[serde(rename = "keep_both")]
    KeepBoth,
    #[serde(rename = "keep_local")]
    KeepLocal,
    #[serde(rename = "keep_roaming")]
    KeepRoaming,
}

impl RoamingConflictResolution {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::KeepBoth => "keep_both",
            Self::KeepLocal => "keep_local",
            Self::KeepRoaming => "keep_roaming",
        }
    }
}

impl fmt::Display for RoamingConflictResolution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RoamingConflictResolution {
    type Err = TinctureError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "keep_both" => Ok(Self::KeepBoth),
            "keep_local" => Ok(Self::KeepLocal),
            "keep_roaming" => Ok(Self::KeepRoaming),
            other => Err(TinctureError::Validation(format!(
                "invalid RoamingConflictResolution value '{other}'"
            ))),
        }
    }
}

string_enum!(SpaceVisibility {
    PublicLan => "PUBLIC_LAN",
    Private => "PRIVATE",
});

string_enum!(SpaceProfile {
    Standard => "STANDARD",
    SteamVault => "STEAM_VAULT",
});

impl Default for SpaceProfile {
    fn default() -> Self {
        Self::Standard
    }
}

string_enum!(SteamPlatform {
    Windows => "WINDOWS",
    SteamosLinux => "STEAMOS_LINUX",
});

string_enum!(SteamTierState {
    FastPinned => "FAST_PINNED",
    FastCached => "FAST_CACHED",
    SlowArchived => "SLOW_ARCHIVED",
});

string_enum!(SteamDeviceSyncState {
    UpToDate => "UP_TO_DATE",
    PendingPromotion => "PENDING_PROMOTION",
    Updating => "UPDATING",
});

string_enum!(CachePolicy {
    Auto => "AUTO",
    PinAlways => "PIN_ALWAYS",
    BypassSsd => "BYPASS_SSD",
});

string_enum!(NodeKind {
    Dir => "DIR",
    File => "FILE",
    Trashed => "TRASHED",
});

string_enum!(CacheState {
    Ingesting => "INGESTING",
    Cached => "CACHED",
    Pinned => "PINNED",
    Hydrating => "HYDRATING",
    Archived => "ARCHIVED",
});

string_enum!(ReplicaState {
    Writing => "WRITING",
    Verified => "VERIFIED",
    Stale => "STALE",
});

string_enum!(OffsiteState {
    Queued => "QUEUED",
    Uploading => "UPLOADING",
    OffsiteProtected => "OFFSITE_PROTECTED",
    Failed => "FAILED",
});

string_enum!(ProtectionLevel {
    UnbackedUp => "UNBACKED_UP",
    LocalSingle => "LOCAL_SINGLE",
    LocalMirrored => "LOCAL_MIRRORED",
    OffsiteProtected => "OFFSITE_PROTECTED",
});

string_enum!(ScrubStatus {
    Running => "RUNNING",
    Completed => "COMPLETED",
    Failed => "FAILED",
});

string_enum!(ScrubIssue {
    BitRotMismatch => "BIT_ROT_MISMATCH",
    MissingOnDisk => "MISSING_ON_DISK",
});

string_enum!(CloudProvider {
    B2 => "b2",
    S3 => "s3",
    R2 => "r2",
    Gdrive => "gdrive",
    Icloud => "icloud",
    Dropbox => "dropbox",
    Onedrive => "onedrive",
    LocalVault => "local_vault",
});

string_enum!(CloudStorageFormat {
    Tincenc3 => "TINCENC3",
    Readable => "READABLE",
});

impl Default for CloudStorageFormat {
    fn default() -> Self {
        Self::Tincenc3
    }
}

string_enum!(CloudBalancePolicy {
    FullMirror => "FULL_MIRROR",
    RecentShield => "RECENT_SHIELD",
});

impl Default for CloudBalancePolicy {
    fn default() -> Self {
        Self::FullMirror
    }
}

string_enum!(MediaKind {
    Video => "VIDEO",
    Image => "IMAGE",
    Audio => "AUDIO",
    Document => "DOCUMENT",
    Other => "OTHER",
});

string_enum!(ProxyStatus {
    None => "NONE",
    Generating => "GENERATING",
    Ready => "READY",
    Unsupported => "UNSUPPORTED",
    Failed => "FAILED",
});

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveManifest {
    pub drive_id: String,
    pub volume_uuid: String,
    pub label: String,
    pub adopted_at: i64,
    pub signature: String,
}

impl DriveManifest {
    pub fn new(drive_id: String, volume_uuid: String, label: String, adopted_at: i64) -> Self {
        let signature = Self::compute_signature(&drive_id, &volume_uuid, adopted_at);
        Self {
            drive_id,
            volume_uuid,
            label,
            adopted_at,
            signature,
        }
    }

    pub fn compute_signature(drive_id: &str, volume_uuid: &str, adopted_at: i64) -> String {
        let mut hasher = blake3::Hasher::new_derive_key("tincture.aipothery.drive-manifest.v1");
        hasher.update(drive_id.as_bytes());
        hasher.update(b":");
        hasher.update(volume_uuid.as_bytes());
        hasher.update(b":");
        hasher.update(adopted_at.to_string().as_bytes());
        hasher.finalize().to_hex().to_string()
    }

    pub fn verify_signature(&self) -> bool {
        let expected =
            Self::compute_signature(&self.drive_id, &self.volume_uuid, self.adopted_at);
        self.signature == expected
    }

    pub fn parse_toml(raw: &str) -> Result<Self> {
        parse_drive_manifest_toml(raw)
    }

    pub fn parse_and_verify_toml(raw: &str) -> Result<Self> {
        let manifest = Self::parse_toml(raw)?;
        if !manifest.verify_signature() {
            return Err(TinctureError::Validation(
                "drive.toml signature verification failed".to_string(),
            ));
        }
        Ok(manifest)
    }

    pub fn to_toml_string(&self) -> Result<String> {
        Ok(format!(
            "drive_id = {}\nvolume_uuid = {}\nlabel = {}\nadopted_at = {}\nsignature = {}\n",
            escape_toml_basic_string(&self.drive_id),
            escape_toml_basic_string(&self.volume_uuid),
            escape_toml_basic_string(&self.label),
            self.adopted_at,
            escape_toml_basic_string(&self.signature),
        ))
    }
}

fn escape_toml_basic_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn strip_toml_comment_and_ws(mut rest: &str) -> Result<()> {
    rest = rest.trim_start();
    if rest.is_empty() || rest.starts_with('#') {
        Ok(())
    } else {
        Err(TinctureError::Serialization(format!(
            "unexpected trailing characters in drive.toml: '{rest}'"
        )))
    }
}

fn parse_toml_string_value(raw: &str) -> Result<String> {
    let trimmed = raw.trim_start();
    if let Some(after_quote) = trimmed.strip_prefix('\'') {
        if let Some(end_idx) = after_quote.find('\'') {
            let val = &after_quote[..end_idx];
            strip_toml_comment_and_ws(&after_quote[end_idx + 1..])?;
            return Ok(val.to_string());
        }
        return Err(TinctureError::Serialization(
            "unterminated literal string in drive.toml".to_string(),
        ));
    }

    let Some(after_quote) = trimmed.strip_prefix('"') else {
        return Err(TinctureError::Serialization(format!(
            "expected quoted TOML string in drive.toml, got '{trimmed}'"
        )));
    };
    let mut out = String::new();
    let mut chars = after_quote.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => {
                strip_toml_comment_and_ws(&after_quote[idx + 1..])?;
                return Ok(out);
            }
            '\\' => {
                let (_, esc) = chars.next().ok_or_else(|| {
                    TinctureError::Serialization("unterminated escape in drive.toml".to_string())
                })?;
                match esc {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000C}'),
                    'u' | 'U' => {
                        let digits = if esc == 'u' { 4 } else { 8 };
                        let mut hex_str = String::with_capacity(digits);
                        for _ in 0..digits {
                            let (_, d) = chars.next().ok_or_else(|| {
                                TinctureError::Serialization(
                                    "short unicode escape in drive.toml".to_string(),
                                )
                            })?;
                            hex_str.push(d);
                        }
                        let code = u32::from_str_radix(&hex_str, 16).map_err(|_| {
                            TinctureError::Serialization(format!(
                                "invalid unicode escape '\\{esc}{hex_str}' in drive.toml"
                            ))
                        })?;
                        let decoded = char::from_u32(code).ok_or_else(|| {
                            TinctureError::Serialization(format!(
                                "invalid unicode scalar U+{code:X} in drive.toml"
                            ))
                        })?;
                        out.push(decoded);
                    }
                    other => {
                        return Err(TinctureError::Serialization(format!(
                            "unsupported escape '\\{other}' in drive.toml"
                        )));
                    }
                }
            }
            c => out.push(c),
        }
    }

    Err(TinctureError::Serialization(
        "unterminated basic string in drive.toml".to_string(),
    ))
}

fn parse_toml_i64_value(raw: &str) -> Result<i64> {
    let no_comment = raw.split('#').next().unwrap_or(raw).trim();
    let cleaned = no_comment.replace('_', "");
    cleaned.parse::<i64>().map_err(|e| {
        TinctureError::Serialization(format!("invalid integer '{no_comment}' in drive.toml: {e}"))
    })
}

fn parse_drive_manifest_toml(raw: &str) -> Result<DriveManifest> {
    let mut drive_id: Option<String> = None;
    let mut volume_uuid: Option<String> = None;
    let mut label: Option<String> = None;
    let mut adopted_at: Option<i64> = None;
    let mut signature: Option<String> = None;

    for (line_idx, raw_line) in raw.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (key_raw, val_raw) = trimmed.split_once('=').ok_or_else(|| {
            TinctureError::Serialization(format!(
                "invalid drive.toml line {} (expected key = value)",
                line_idx + 1
            ))
        })?;
        let key = key_raw.trim();
        match key {
            "drive_id" => {
                if drive_id.is_some() {
                    return Err(TinctureError::Serialization(
                        "duplicate key 'drive_id' in drive.toml".to_string(),
                    ));
                }
                drive_id = Some(parse_toml_string_value(val_raw)?);
            }
            "volume_uuid" => {
                if volume_uuid.is_some() {
                    return Err(TinctureError::Serialization(
                        "duplicate key 'volume_uuid' in drive.toml".to_string(),
                    ));
                }
                volume_uuid = Some(parse_toml_string_value(val_raw)?);
            }
            "label" => {
                if label.is_some() {
                    return Err(TinctureError::Serialization(
                        "duplicate key 'label' in drive.toml".to_string(),
                    ));
                }
                label = Some(parse_toml_string_value(val_raw)?);
            }
            "adopted_at" => {
                if adopted_at.is_some() {
                    return Err(TinctureError::Serialization(
                        "duplicate key 'adopted_at' in drive.toml".to_string(),
                    ));
                }
                adopted_at = Some(parse_toml_i64_value(val_raw)?);
            }
            "signature" => {
                if signature.is_some() {
                    return Err(TinctureError::Serialization(
                        "duplicate key 'signature' in drive.toml".to_string(),
                    ));
                }
                signature = Some(parse_toml_string_value(val_raw)?);
            }
            other => {
                return Err(TinctureError::Serialization(format!(
                    "unexpected key '{other}' in drive.toml"
                )));
            }
        }
    }

    Ok(DriveManifest {
        drive_id: drive_id.ok_or_else(|| {
            TinctureError::Serialization("missing key 'drive_id' in drive.toml".to_string())
        })?,
        volume_uuid: volume_uuid.ok_or_else(|| {
            TinctureError::Serialization("missing key 'volume_uuid' in drive.toml".to_string())
        })?,
        label: label.ok_or_else(|| {
            TinctureError::Serialization("missing key 'label' in drive.toml".to_string())
        })?,
        adopted_at: adopted_at.ok_or_else(|| {
            TinctureError::Serialization("missing key 'adopted_at' in drive.toml".to_string())
        })?,
        signature: signature.ok_or_else(|| {
            TinctureError::Serialization("missing key 'signature' in drive.toml".to_string())
        })?,
    })
}

/// Reads and verifies `<mount>/.tincture_pool/drive.toml` if present.
pub async fn read_drive_manifest(mount_path: &Path) -> Result<Option<DriveManifest>> {
    let manifest_path = mount_path.join(POOL_DIR_NAME).join(DRIVE_MANIFEST_NAME);
    if !tokio::fs::try_exists(&manifest_path).await.unwrap_or(false) {
        return Ok(None);
    }
    let raw = tokio::fs::read_to_string(&manifest_path).await?;
    let manifest = DriveManifest::parse_toml(&raw).map_err(|e| {
        TinctureError::Serialization(format!(
            "invalid drive.toml at '{}': {e}",
            manifest_path.display()
        ))
    })?;
    if !manifest.verify_signature() {
        return Err(TinctureError::Validation(format!(
            "drive.toml signature verification failed at '{}'",
            manifest_path.display()
        )));
    }
    Ok(Some(manifest))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredDrive {
    pub device_identifier: String,
    pub volume_uuid: String,
    pub label: String,
    pub mount_path: String,
    pub fs_type: String,
    pub is_apfs: bool,
    pub actionable_hint: Option<String>,
    pub solid_state: bool,
    pub suggested_tier: DriveTier,
    pub capacity_bytes: i64,
    pub free_bytes: i64,
    pub adopted_drive_id: Option<String>,
    pub adopted_status: Option<DriveStatus>,
    #[serde(default)]
    pub raid_mode: Option<String>,
    #[serde(default)]
    pub adopted_role: Option<DriveRole>,
    #[serde(default)]
    pub is_external_shuttle: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveRecord {
    pub drive_id: String,
    pub volume_uuid: String,
    pub label: String,
    pub last_mount_path: String,
    pub tier: DriveTier,
    pub fs_type: String,
    pub capacity_bytes: i64,
    pub reserved_free_bytes: i64,
    pub status: DriveStatus,
    #[serde(default)]
    pub drive_role: DriveRole,
    #[serde(default)]
    pub raid_mode: Option<String>,
    #[serde(default = "default_working_folder_rel_path")]
    pub working_folder_rel_path: String,
    #[serde(default)]
    pub roaming_reconcile_status: RoamingReconcileStatus,
    #[serde(default)]
    pub last_roaming_scan_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpaceRecord {
    pub space_id: String,
    pub slug: String,
    pub display_name: String,
    pub visibility: SpaceVisibility,
    pub soft_quota_bytes: Option<i64>,
    pub hard_quota_bytes: Option<i64>,
    pub target_replicas: i64,
    pub cache_policy: CachePolicy,
    pub offsite_enabled: bool,
    #[serde(default)]
    pub profile: SpaceProfile,
    #[serde(default)]
    pub cloud_only_enabled: bool,
    #[serde(default)]
    pub cloud_sync_policy: CloudBalancePolicy,
    #[serde(default = "default_recent_shield_days")]
    pub recent_shield_days: i64,
    #[serde(default = "default_true")]
    pub pause_on_metered: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpaceSummary {
    #[serde(flatten)]
    pub space: SpaceRecord,
    pub used_bytes: i64,
    pub file_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSpaceInput {
    pub slug: String,
    pub display_name: String,
    pub visibility: SpaceVisibility,
    pub soft_quota_bytes: Option<i64>,
    pub hard_quota_bytes: Option<i64>,
    pub target_replicas: i64,
    pub cache_policy: CachePolicy,
    pub offsite_enabled: bool,
    #[serde(default)]
    pub profile: SpaceProfile,
    #[serde(default)]
    pub cloud_only_enabled: bool,
    #[serde(default)]
    pub cloud_sync_policy: CloudBalancePolicy,
    #[serde(default)]
    pub recent_shield_days: Option<i64>,
    #[serde(default)]
    pub pause_on_metered: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateSpaceQuotaInput {
    pub soft_quota_bytes: Option<i64>,
    pub hard_quota_bytes: Option<i64>,
    pub target_replicas: Option<i64>,
    pub cache_policy: Option<CachePolicy>,
    pub visibility: Option<SpaceVisibility>,
    #[serde(default)]
    pub offsite_enabled: Option<bool>,
    #[serde(default)]
    pub cloud_only_enabled: Option<bool>,
    #[serde(default)]
    pub cloud_sync_policy: Option<CloudBalancePolicy>,
    #[serde(default)]
    pub recent_shield_days: Option<i64>,
    #[serde(default)]
    pub pause_on_metered: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualNode {
    pub node_id: String,
    pub space_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub virtual_path: String,
    pub kind: NodeKind,
    pub size_bytes: i64,
    pub blake3_hash: Option<String>,
    #[serde(default)]
    pub quick_blake3: Option<String>,
    pub cache_state: CacheState,
    pub mtime_unix_ms: i64,
    pub last_accessed_ms: i64,
    #[serde(default = "default_one")]
    pub version_seq: i64,
    #[serde(default)]
    pub origin_device_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhysicalReplica {
    pub replica_id: String,
    pub node_id: String,
    pub drive_id: String,
    pub relative_disk_path: String,
    pub state: ReplicaState,
    pub verified_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicaLocation {
    pub replica: PhysicalReplica,
    pub drive: DriveRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OffsiteReplica {
    pub offsite_id: String,
    pub node_id: String,
    #[serde(default)]
    pub target_id: Option<String>,
    pub provider: String,
    pub remote_object_key: String,
    pub encrypted: bool,
    pub state: OffsiteState,
    pub verified_at: Option<i64>,
    pub synced_blake3_hash: Option<String>,
    #[serde(default)]
    pub evictable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateFileEntry {
    pub relative_path: String,
    pub size_bytes: i64,
    pub blake3_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileVerificationResult {
    pub relative_path: String,
    pub size_bytes: i64,
    pub blake3_hash: String,
    pub protection_level: ProtectionLevel,
    pub verified_drive_count: usize,
    pub required_replicas: i64,
    pub matched_spaces: Vec<String>,
    pub satisfies_policy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeToDeleteReport {
    pub target_path: Option<String>,
    pub safe_to_delete_locally: bool,
    pub total_files: usize,
    pub total_bytes: i64,
    pub unbacked_up_count: usize,
    pub local_single_count: usize,
    pub local_mirrored_count: usize,
    pub offsite_protected_count: usize,
    pub files: Vec<FileVerificationResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub blake3_hash: String,
    pub size_bytes: i64,
    pub duplicate_count: usize,
    pub reclaimable_bytes: i64,
    pub nodes: Vec<VirtualNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolHealthSummary {
    pub total_drives: usize,
    pub online_drives: usize,
    pub offline_drives: usize,
    pub fast_capacity_bytes: i64,
    pub fast_reserved_bytes: i64,
    pub slow_capacity_bytes: i64,
    pub slow_reserved_bytes: i64,
    pub total_capacity_bytes: i64,
    pub total_used_bytes: i64,
    pub total_files: i64,
    pub trashed_files: i64,
    pub spaces_count: usize,
    pub drives: Vec<DriveRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvictionReport {
    pub files_evicted: usize,
    pub bytes_freed_from_fast: i64,
    pub demoted_to_slow_first: usize,
    pub evicted_node_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScrubRun {
    pub scrub_id: String,
    pub started_at: i64,
    pub completed_at: Option<i64>,
    pub replicas_checked: i64,
    pub replicas_healthy: i64,
    pub corrupted_found: i64,
    pub replicas_healed: i64,
    pub status: ScrubStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScrubFinding {
    pub finding_id: String,
    pub scrub_id: String,
    pub node_id: String,
    pub drive_id: String,
    pub virtual_path: String,
    pub issue: ScrubIssue,
    pub expected_blake3: String,
    pub actual_blake3: Option<String>,
    pub healed: bool,
    pub detected_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScrubReport {
    pub run: ScrubRun,
    pub findings: Vec<ScrubFinding>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudTarget {
    pub target_id: String,
    pub name: String,
    pub provider: CloudProvider,
    pub endpoint_or_path: String,
    pub bucket_name: Option<String>,
    pub region: Option<String>,
    pub access_key_id: Option<String>,
    pub has_credentials: bool,
    pub key_fingerprint: String,
    pub enabled: bool,
    pub created_at: i64,
    #[serde(default)]
    pub storage_format: CloudStorageFormat,
    #[serde(default)]
    pub balance_policy: CloudBalancePolicy,
    #[serde(default)]
    pub quota_bytes: Option<i64>,
    #[serde(default)]
    pub used_bytes: Option<i64>,
    #[serde(default)]
    pub account_email: Option<String>,
    #[serde(default)]
    pub shield_window_days: Option<i64>,
    #[serde(default)]
    pub has_oauth_token: bool,
    #[serde(default)]
    pub token_expires_at: Option<i64>,
    #[serde(default)]
    pub oauth_client_id: Option<String>,
    #[serde(default)]
    pub oauth_token_endpoint: Option<String>,
    #[serde(default)]
    pub api_base_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudTargetQuota {
    pub target_id: String,
    pub provider: CloudProvider,
    pub quota_bytes: Option<i64>,
    pub used_bytes: Option<i64>,
    pub free_bytes: Option<i64>,
    pub account_email: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCloudTargetInput {
    pub name: String,
    pub provider: CloudProvider,
    pub endpoint_or_path: String,
    pub bucket_name: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub access_key_id: Option<String>,
    #[serde(default)]
    pub secret_access_key: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub storage_format: CloudStorageFormat,
    #[serde(default)]
    pub balance_policy: CloudBalancePolicy,
    #[serde(default)]
    pub shield_window_days: Option<i64>,
    #[serde(default)]
    pub oauth_client_id: Option<String>,
    #[serde(default)]
    pub oauth_token_endpoint: Option<String>,
    #[serde(default)]
    pub api_base_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OffsiteSyncReport {
    pub files_considered: usize,
    pub files_uploaded: usize,
    pub files_skipped_already_protected: usize,
    pub files_failed: usize,
    pub bytes_encrypted_uploaded: i64,
    pub synced_node_ids: Vec<String>,
    #[serde(default)]
    pub files_pruned_by_shield: usize,
    #[serde(default)]
    pub paused_due_to_metered: bool,
    #[serde(default)]
    pub files_deferred_metered: usize,
}

string_enum!(DropEntryStatus {
    PendingOffline => "PENDING_OFFLINE",
    IngestedVerifying => "INGESTED_VERIFYING",
    SafeToReclaim => "SAFE_TO_RECLAIM",
});

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteTokenRecord {
    pub token_id: String,
    pub label: String,
    pub scope_space_id: Option<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedRemoteToken {
    pub token: RemoteTokenRecord,
    pub plaintext_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DropQueueEntry {
    pub relative_path: String,
    pub size_bytes: i64,
    pub blake3_hash: String,
    pub status: DropEntryStatus,
    pub protection_level: Option<ProtectionLevel>,
    pub verified_drive_count: usize,
    pub required_replicas: i64,
    pub last_checked_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DropQueueSyncReport {
    pub drop_folder: String,
    pub space_slug: String,
    pub total_files: usize,
    pub pending_offline_count: usize,
    pub newly_ingested_count: usize,
    pub safe_to_reclaim_count: usize,
    pub entries: Vec<DropQueueEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaAsset {
    pub node_id: String,
    pub media_kind: MediaKind,
    pub mime_type: String,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub duration_ms: Option<i64>,
    pub codec: Option<String>,
    pub camera_model: Option<String>,
    pub tags: Vec<String>,
    pub transcript_excerpt: Option<String>,
    pub proxy_status: ProxyStatus,
    pub proxy_disk_path: Option<String>,
    pub proxy_error: Option<String>,
    pub indexed_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaIndexReport {
    pub files_scanned: usize,
    pub assets_indexed: usize,
    pub indexed_node_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaTranscriptCue {
    pub cue_id: String,
    pub node_id: String,
    pub cue_index: i64,
    pub start_ms: i64,
    pub end_ms: i64,
    pub text: String,
    pub formatted_timecode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaTranscriptCueHit {
    pub cue_id: String,
    pub cue_index: i64,
    pub start_ms: i64,
    pub end_ms: i64,
    pub formatted_timecode: String,
    pub text: String,
}

impl From<MediaTranscriptCue> for MediaTranscriptCueHit {
    fn from(cue: MediaTranscriptCue) -> Self {
        Self {
            cue_id: cue.cue_id,
            cue_index: cue.cue_index,
            start_ms: cue.start_ms,
            end_ms: cue.end_ms,
            formatted_timecode: cue.formatted_timecode,
            text: cue.text,
        }
    }
}

/// Formats a non-negative millisecond timestamp as `HH:MM:SS` or `MM:SS`.
pub fn format_timecode_ms(ms: i64) -> String {
    if ms <= 0 {
        return "00:00".to_string();
    }
    let total_secs = ms / 1000;
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    if hours > 0 {
        format!("{hours:02}:{mins:02}:{secs:02}")
    } else {
        format!("{mins:02}:{secs:02}")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaSearchHit {
    pub node: VirtualNode,
    pub asset: MediaAsset,
    pub space_slug: String,
    #[serde(default)]
    pub matched_cues: Vec<MediaTranscriptCueHit>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpaceCredentialsStatus {
    pub configured: bool,
    pub username: Option<String>,
    pub updated_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeDetails {
    pub node: VirtualNode,
    pub replicas: Vec<ReplicaLocation>,
    pub offsite_replicas: Vec<OffsiteReplica>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrownfieldImportReport {
    pub drive_id: String,
    pub space_slug: String,
    pub files_imported: usize,
    pub bytes_imported: i64,
    pub virtual_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbSnapshotReport {
    pub snapshots_written: usize,
    pub snapshot_paths: Vec<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbRecoveryReport {
    pub source_snapshot_path: String,
    pub restored_db_path: String,
    pub drives_reconciled: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryCandidate {
    pub drive_id: String,
    pub mount_path: String,
    pub label: String,
    pub snapshot_path: String,
    pub modified_at_ms: i64,
    pub size_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OffsiteRestoreReport {
    pub files_restored: usize,
    pub bytes_decrypted: i64,
    pub files_skipped: usize,
    pub files_failed: usize,
    pub restored_node_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveDrainReport {
    pub drive_id: String,
    pub status: DriveStatus,
    pub files_migrated: usize,
    pub bytes_migrated: i64,
    pub remaining_unique_files: usize,
    pub safe_to_eject: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrashPurgeReport {
    pub nodes_purged: usize,
    pub physical_files_unlinked: usize,
    pub bytes_reclaimed: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticLogEntry {
    pub log_id: String,
    pub timestamp_ms: i64,
    pub level: String,
    pub subsystem: String,
    pub target: String,
    pub event_kind: Option<String>,
    pub space_slug: Option<String>,
    pub drive_id: Option<String>,
    pub pid: i64,
    pub message: String,
    pub fields_json: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiagnosticLogQuery {
    pub level: Option<String>,
    pub subsystem: Option<String>,
    pub space_slug: Option<String>,
    pub search: Option<String>,
    pub since_ms: Option<i64>,
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LowHeadroomDrive {
    pub drive_id: String,
    pub label: String,
    pub tier: DriveTier,
    pub mount_path: String,
    pub available_bytes: i64,
    pub reserved_free_bytes: i64,
    pub headroom_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolDiagnosticsReport {
    pub healthy: bool,
    pub offline_drives: Vec<DriveRecord>,
    pub draining_drives: Vec<DriveRecord>,
    pub low_headroom_drives: Vec<LowHeadroomDrive>,
    pub under_replicated_files: i64,
    pub stale_replicas: i64,
    pub stuck_ingesting_nodes: i64,
    pub stuck_hydrating_nodes: i64,
    pub failed_proxies: i64,
    pub failed_offsite_syncs: i64,
    pub recent_error_count_1h: i64,
    pub recent_warn_count_1h: i64,
    pub recent_errors: Vec<DiagnosticLogEntry>,
    pub dropped_logs_count: u64,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SteamVaultMeta {
    pub space_id: String,
    pub primary_drive_id: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SteamVaultDevice {
    pub device_id: String,
    pub space_id: String,
    pub slug: String,
    pub display_name: String,
    pub platform: SteamPlatform,
    pub created_at: i64,
    pub last_seen_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SteamVaultApp {
    pub space_id: String,
    pub app_id: String,
    pub depot_signature: String,
    pub platform_hint: SteamPlatform,
    pub name: String,
    pub install_dir: String,
    pub build_id: String,
    pub canonical_bytes: i64,
    pub tier_drive_id: String,
    pub tier_state: SteamTierState,
    pub raw_acf_text: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SteamVaultDeviceApp {
    pub device_id: String,
    pub app_id: String,
    pub depot_signature: String,
    pub installed_build_id: String,
    pub sync_state: SteamDeviceSyncState,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SteamVaultLease {
    pub lease_id: String,
    pub device_id: String,
    pub space_id: String,
    pub app_id: Option<String>,
    pub holder_note: Option<String>,
    pub acquired_at_ms: i64,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SteamVaultSummary {
    pub space: SpaceSummary,
    pub meta: SteamVaultMeta,
    pub devices: Vec<SteamVaultDevice>,
    pub apps: Vec<SteamVaultApp>,
    pub device_apps: Vec<SteamVaultDeviceApp>,
    pub active_leases: Vec<SteamVaultLease>,
    pub logical_total_bytes: i64,
    pub canonical_physical_bytes: i64,
    pub dedup_saved_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SteamReconcileReport {
    pub space_slug: String,
    pub apps_ingested: usize,
    pub promotions_completed: usize,
    pub promotions_deferred: usize,
    pub cloned_files: usize,
    pub copied_files: usize,
    pub bytes_cloned_or_copied: i64,
    pub updated_app_ids: Vec<String>,
    pub deferred_device_apps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SteamAppTierResult {
    pub space_slug: String,
    pub app_id: String,
    pub depot_signature: String,
    pub previous_drive_id: String,
    pub target_drive_id: String,
    pub tier_state: SteamTierState,
    pub bytes_moved: i64,
    pub files_verified: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSteamVaultInput {
    pub slug: String,
    pub display_name: String,
    #[serde(default)]
    pub visibility: Option<SpaceVisibility>,
    #[serde(default)]
    pub soft_quota_bytes: Option<i64>,
    #[serde(default)]
    pub hard_quota_bytes: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterSteamDeviceInput {
    pub slug: String,
    pub display_name: String,
    pub platform: SteamPlatform,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AcquireSteamLeaseInput {
    #[serde(default)]
    pub app_id: Option<String>,
    #[serde(default)]
    pub holder_note: Option<String>,
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
}

/// Host OS identifier used when generating platform-specific share and redirect commands.
pub const HOST_SHARE_OS: &str = if cfg!(target_os = "linux") {
    "linux"
} else if cfg!(target_os = "macos") {
    "macos"
} else {
    std::env::consts::OS
};

/// Returns `true` if `fs_type` is supported for Tincture Pool drive adoption on the current OS.
pub fn is_supported_pool_filesystem(fs_type: &str) -> bool {
    let lower = fs_type.trim().to_ascii_lowercase();
    #[cfg(target_os = "macos")]
    {
        lower == "apfs"
    }
    #[cfg(target_os = "linux")]
    {
        matches!(lower.as_str(), "btrfs" | "xfs" | "ext4" | "apfs")
    }
    #[cfg(windows)]
    {
        matches!(lower.as_str(), "ntfs" | "refs" | "apfs")
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        lower == "apfs"
    }
}

/// Daemon-managed local drop folder watcher persisted in SQLite (`watched_drop_folders`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WatchedDropFolder {
    pub watcher_id: String,
    pub space_id: String,
    pub space_slug: String,
    pub local_path: String,
    pub enabled: bool,
    pub debounce_ms: i64,
    pub last_sync_at: Option<i64>,
    pub last_error: Option<String>,
    pub last_summary: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateWatchedDropFolderInput {
    pub space_slug_or_id: String,
    pub local_path: String,
    #[serde(default)]
    pub debounce_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DropWatcherScanSummary {
    pub watcher_id: String,
    pub space_slug: String,
    pub local_path: String,
    pub total_files: usize,
    pub newly_ingested_count: usize,
    pub pending_offline_count: usize,
    pub safe_to_reclaim_count: usize,
    pub synced_at: i64,
    pub summary_text: String,
}

string_enum!(SpaceRole {
    ReadOnly => "READ_ONLY",
    IngestOnly => "INGEST_ONLY",
    SpaceAdmin => "SPACE_ADMIN",
});

/// Effective capabilities for a principal on a single Tincture space.
/// Note that `ReadOnly` (`can_read`) and `IngestOnly` (`can_ingest`) are orthogonal;
/// only `SpaceAdmin` (or global admin) grants all three capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SpaceCapabilities {
    pub can_read: bool,
    pub can_ingest: bool,
    pub can_admin: bool,
}

impl SpaceCapabilities {
    pub const fn none() -> Self {
        Self {
            can_read: false,
            can_ingest: false,
            can_admin: false,
        }
    }

    pub const fn all() -> Self {
        Self {
            can_read: true,
            can_ingest: true,
            can_admin: true,
        }
    }

    pub const fn can_browse(&self) -> bool {
        self.can_read || self.can_ingest || self.can_admin
    }
}

impl SpaceRole {
    pub const fn capabilities(self) -> SpaceCapabilities {
        match self {
            Self::ReadOnly => SpaceCapabilities {
                can_read: true,
                can_ingest: false,
                can_admin: false,
            },
            Self::IngestOnly => SpaceCapabilities {
                can_read: false,
                can_ingest: true,
                can_admin: false,
            },
            Self::SpaceAdmin => SpaceCapabilities::all(),
        }
    }
}

/// Public RBAC user record. Never contains password hashes, salts, or API token hashes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserRecord {
    pub user_id: String,
    pub username: String,
    pub display_name: String,
    pub is_global_admin: bool,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateUserInput {
    pub username: String,
    pub display_name: String,
    pub password: String,
    #[serde(default)]
    pub is_global_admin: bool,
}

/// Returned once when a user is created or their API token is rotated.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedUser {
    pub user: UserRecord,
    pub api_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpaceRoleGrant {
    pub user_id: String,
    pub username: String,
    pub display_name: String,
    pub space_id: String,
    pub space_slug: String,
    pub role: SpaceRole,
    pub granted_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserLoginResult {
    pub user: UserRecord,
    pub session_token: String,
    pub expires_at: i64,
    pub grants: Vec<SpaceRoleGrant>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PrincipalKind {
    Unauthenticated,
    LegacyGlobalAdmin,
    User,
    LegacySpaceCredential,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrincipalContext {
    pub kind: PrincipalKind,
    pub is_global_admin: bool,
    pub user: Option<UserRecord>,
    pub scoped_space_id: Option<String>,
}

impl PrincipalContext {
    pub fn unauthenticated() -> Self {
        Self {
            kind: PrincipalKind::Unauthenticated,
            is_global_admin: false,
            user: None,
            scoped_space_id: None,
        }
    }

    pub fn legacy_global_admin() -> Self {
        Self {
            kind: PrincipalKind::LegacyGlobalAdmin,
            is_global_admin: true,
            user: None,
            scoped_space_id: None,
        }
    }

    pub fn from_user(user: UserRecord) -> Self {
        let is_global_admin = user.enabled && user.is_global_admin;
        Self {
            kind: PrincipalKind::User,
            is_global_admin,
            user: Some(user),
            scoped_space_id: None,
        }
    }

    pub fn legacy_space_credential(space_id: String) -> Self {
        Self {
            kind: PrincipalKind::LegacySpaceCredential,
            is_global_admin: false,
            user: None,
            scoped_space_id: Some(space_id),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppleRaidInfo {
    pub uuid: String,
    pub name: String,
    pub raid_type: String,
    pub status: String,
    pub device_node: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalSavedMatch {
    pub node_id: String,
    pub space_id: String,
    pub space_slug: String,
    pub virtual_path: String,
    pub destination_drives: Vec<String>,
    pub offsite_providers: Vec<String>,
    pub durable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalExplorerEntry {
    pub name: String,
    pub relative_path: String,
    pub is_dir: bool,
    pub size_bytes: i64,
    pub mtime_unix_ms: i64,
    pub quick_blake3: Option<String>,
    pub badge: Option<ExternalBackupBadge>,
    pub keep_locked: bool,
    pub saved_matches: Vec<ExternalSavedMatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalExploreReport {
    pub volume_uuid: String,
    pub label: String,
    pub fs_type: String,
    pub mount_path: String,
    pub current_path: String,
    pub raid_mode: Option<String>,
    pub entries: Vec<ExternalExplorerEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalKeepLock {
    pub volume_uuid: String,
    pub relative_path: String,
    pub locked_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalCleanupFileResult {
    pub relative_path: String,
    pub deleted: bool,
    pub skipped_reason: Option<String>,
    pub verified_blake3: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalCleanupReport {
    pub volume_uuid: String,
    pub mount_path: String,
    pub deleted_count: usize,
    pub bytes_freed: i64,
    pub skipped_count: usize,
    pub results: Vec<ExternalCleanupFileResult>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TravelDriveConfigInput {
    #[serde(default)]
    pub drive_role: Option<DriveRole>,
    #[serde(default)]
    pub reserved_free_bytes: Option<i64>,
    #[serde(default)]
    pub working_folder_rel_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TravelEvictionCandidate {
    pub node_id: String,
    pub virtual_path: String,
    pub size_bytes: i64,
    pub eligible: bool,
    pub blocked_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TravelEvictionReport {
    pub drive_id: String,
    pub dry_run: bool,
    pub target_bytes_to_free: i64,
    pub files_evicted: usize,
    pub bytes_freed: i64,
    pub evicted_node_ids: Vec<String>,
    pub candidates: Vec<TravelEvictionCandidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageRuntimeSettings {
    pub metered_network_active: bool,
    pub scratch_budget_bytes: i64,
    pub device_id: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudScratchEntry {
    pub node_id: String,
    pub relative_cache_path: String,
    pub size_bytes: i64,
    pub last_accessed_ms: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LedgerSyncState {
    pub target_id: String,
    pub last_synced_at: i64,
    pub entry_count: i64,
    pub ledger_digest: String,
    pub device_id: String,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageModeReport {
    pub mode: StorageModeKind,
    pub device_id: String,
    pub online_pool_drives: usize,
    pub offline_pool_drives: usize,
    pub enabled_cloud_targets: usize,
    pub metered_network_active: bool,
    pub metered_env_override: bool,
    pub scratch_budget_bytes: i64,
    pub scratch_used_bytes: i64,
    pub scratch_entry_count: usize,
    pub pending_backfill_files: usize,
    pub pending_backfill_bytes: i64,
    pub unresolved_conflicts: usize,
    pub offline_ledger_entries: usize,
    pub ledger_sync_states: Vec<LedgerSyncState>,
    pub spaces: Vec<SpaceRecord>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateStorageModeSettingsInput {
    #[serde(default)]
    pub metered_network_active: Option<bool>,
    #[serde(default)]
    pub scratch_budget_bytes: Option<i64>,
    #[serde(default, alias = "space", alias = "space_id", alias = "space_slug")]
    pub space_slug_or_id: Option<String>,
    #[serde(default)]
    pub cloud_only_enabled: Option<bool>,
    #[serde(default)]
    pub cloud_sync_policy: Option<CloudBalancePolicy>,
    #[serde(default)]
    pub recent_shield_days: Option<i64>,
    #[serde(default)]
    pub pause_on_metered: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolBackfillReport {
    pub files_considered: usize,
    pub files_backfilled: usize,
    pub files_skipped: usize,
    pub files_failed: usize,
    pub bytes_backfilled: i64,
    pub scratch_released_files: usize,
    pub scratch_released_bytes: i64,
    pub backfilled_node_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineLedgerSyncReport {
    pub device_id: String,
    pub targets_synced: usize,
    pub targets_failed: usize,
    pub local_entries_exported: usize,
    pub remote_entries_merged: usize,
    pub total_ledger_entries: usize,
    pub ledger_digest: String,
    pub sync_states: Vec<LedgerSyncState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoamingConflictRecord {
    pub conflict_id: String,
    pub drive_id: String,
    pub space_id: String,
    pub node_id: Option<String>,
    pub virtual_path: String,
    pub conflict_path: String,
    pub local_blake3: Option<String>,
    pub remote_blake3: Option<String>,
    pub base_blake3: Option<String>,
    pub origin_device_id: String,
    pub resolved: bool,
    pub detected_at: i64,
    pub resolved_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoamingReconcileReport {
    pub drives_scanned: usize,
    pub entries_applied: usize,
    pub files_ingested: usize,
    pub files_fast_forwarded: usize,
    pub conflicts_detected: usize,
    pub invalid_entries_rejected: usize,
    pub conflicts: Vec<RoamingConflictRecord>,
}

string_enum!(SmartHealthStatus {
    Healthy => "HEALTHY",
    Warning => "WARNING",
    Critical => "CRITICAL",
    Unavailable => "UNAVAILABLE",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveSmartSnapshot {
    pub snapshot_id: String,
    pub drive_id: String,
    pub health_status: SmartHealthStatus,
    pub temperature_celsius: Option<i64>,
    pub wear_percent: Option<i64>,
    pub power_on_hours: Option<i64>,
    pub reallocated_sectors: Option<i64>,
    pub media_errors: Option<i64>,
    pub summary: String,
    pub source: String,
    pub checked_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartHealthReport {
    pub checked_at: i64,
    pub overall_status: SmartHealthStatus,
    pub total_drives: usize,
    pub healthy_count: usize,
    pub warning_count: usize,
    pub critical_count: usize,
    pub unavailable_count: usize,
    pub snapshots: Vec<DriveSmartSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudAutosyncConfig {
    pub enabled: bool,
    pub interval_secs: i64,
    pub last_run_at: Option<i64>,
    pub last_status: Option<String>,
    pub last_summary: Option<String>,
    pub last_files_uploaded: i64,
    pub last_error: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateCloudAutosyncInput {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub interval_secs: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudAutosyncRunResult {
    pub status: String,
    pub ran_at: i64,
    pub files_uploaded: usize,
    pub files_considered: usize,
    pub files_failed: usize,
    pub ledger_targets_synced: usize,
    pub ledger_targets_failed: usize,
    pub summary: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum WebhookProvider {
    #[serde(rename = "slack")]
    Slack,
    #[serde(rename = "discord")]
    Discord,
    #[serde(rename = "generic")]
    Generic,
}

impl WebhookProvider {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Slack => "slack",
            Self::Discord => "discord",
            Self::Generic => "generic",
        }
    }
}

impl fmt::Display for WebhookProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WebhookProvider {
    type Err = TinctureError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "slack" => Ok(Self::Slack),
            "discord" => Ok(Self::Discord),
            "generic" => Ok(Self::Generic),
            other => Err(TinctureError::Validation(format!(
                "invalid WebhookProvider value '{other}' (expected 'slack', 'discord', or 'generic')"
            ))),
        }
    }
}

impl<'de> serde::Deserialize<'de> for WebhookProvider {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::from_str(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookEndpointRecord {
    pub webhook_id: String,
    pub name: String,
    pub provider: WebhookProvider,
    pub url: String,
    pub has_secret: bool,
    pub enabled: bool,
    pub events: Vec<String>,
    pub last_status_code: Option<i64>,
    pub last_delivered_at: Option<i64>,
    pub last_error: Option<String>,
    pub created_at: i64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateWebhookInput {
    pub name: String,
    pub provider: WebhookProvider,
    pub url: String,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub events: Vec<String>,
}

impl fmt::Debug for CreateWebhookInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateWebhookInput")
            .field("name", &self.name)
            .field("provider", &self.provider)
            .field("url", &crate::redact_webhook_url(&self.url))
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field("enabled", &self.enabled)
            .field("events", &self.events)
            .finish()
    }
}

string_enum!(WebhookDeliveryStatus {
    Delivered => "DELIVERED",
    Failed => "FAILED",
    BlockedSsrf => "BLOCKED_SSRF",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookDeliveryRecord {
    pub delivery_id: String,
    pub webhook_id: String,
    pub event_kind: String,
    pub status: WebhookDeliveryStatus,
    pub http_status: Option<i64>,
    pub attempts: i64,
    pub error_message: Option<String>,
    pub delivered_at: i64,
}

string_enum!(ShareQualityStop {
    Proofing => "proofing",
    WebHd => "web_hd",
    Ultra4k => "ultra_4k",
    Original => "original",
});

impl Default for ShareQualityStop {
    fn default() -> Self {
        Self::WebHd
    }
}

impl ShareQualityStop {
    pub fn is_original(&self) -> bool {
        matches!(self, Self::Original)
    }

    /// Maximum long-edge dimension in pixels for image derivatives at this quality stop.
    pub fn image_long_edge_px(&self) -> Option<u32> {
        match self {
            Self::Proofing => Some(1600),
            Self::WebHd => Some(2560),
            Self::Ultra4k => Some(3840),
            Self::Original => None,
        }
    }

    /// Maximum long-edge dimension in pixels for video derivatives (1280 for 720p, 1920 for 1080p, 3840 for 4K).
    pub fn video_long_edge_px(&self) -> Option<u32> {
        match self {
            Self::Proofing => Some(1280),
            Self::WebHd => Some(1920),
            Self::Ultra4k => Some(3840),
            Self::Original => None,
        }
    }

    /// Nominal vertical resolution for video derivatives at this quality stop.
    pub fn video_target_height(&self) -> Option<u32> {
        match self {
            Self::Proofing => Some(720),
            Self::WebHd => Some(1080),
            Self::Ultra4k => Some(2160),
            Self::Original => None,
        }
    }
}

string_enum!(UploadSessionStatus {
    Active => "ACTIVE",
    Completed => "COMPLETED",
    Aborted => "ABORTED",
    Expired => "EXPIRED",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadSessionRecord {
    pub upload_id: String,
    pub space_id: String,
    pub virtual_path: String,
    pub total_bytes: i64,
    pub chunk_size_bytes: i64,
    pub received_bytes: i64,
    pub expected_blake3: Option<String>,
    pub staging_path: String,
    pub status: UploadSessionStatus,
    pub created_by_user_id: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareLinkRecord {
    pub share_id: String,
    pub token_prefix: String,
    pub space_id: String,
    pub node_id: Option<String>,
    pub virtual_path: String,
    pub title: String,
    pub share_quality: ShareQualityStop,
    pub allow_download: bool,
    pub allow_comments: bool,
    pub has_passcode: bool,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub access_count: i64,
    pub last_accessed_at: Option<i64>,
    pub created_by_user_id: Option<String>,
    pub created_at: i64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedShareLink {
    pub share: ShareLinkRecord,
    pub token: String,
    pub share_url: String,
}

impl fmt::Debug for IssuedShareLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedShareLink")
            .field("share", &self.share)
            .field("token", &"<redacted>")
            .field("share_url", &"/s/[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareCommentRecord {
    pub comment_id: String,
    pub share_id: String,
    pub node_id: String,
    pub author_name: String,
    pub body: String,
    pub timestamp_ms: Option<i64>,
    pub created_at: i64,
}

string_enum!(DerivativeStatus {
    Ready => "READY",
    Failed => "FAILED",
    Unsupported => "UNSUPPORTED",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaDerivativeRecord {
    pub derivative_id: String,
    pub blake3_hash: String,
    pub quality_stop: ShareQualityStop,
    pub media_kind: MediaKind,
    pub mime_type: String,
    pub disk_path: String,
    pub size_bytes: i64,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub status: DerivativeStatus,
    pub error_message: Option<String>,
    pub last_accessed_at: i64,
    pub created_at: i64,
}
