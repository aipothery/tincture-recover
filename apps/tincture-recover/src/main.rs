use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use tincture_core::{
    decode_pool_catalog_json, decrypt_file_tincenc_verified, decrypt_offsite_catalog_file,
    hash_file_blake3, normalize_virtual_path, split_parent_and_name, validate_slug, DriveManifest,
    OffsiteCatalogEntry, Zeroizing, OFFSITE_CATALOG_REL_PATH, POOL_CATALOG_REL_PATH, POOL_DIR_NAME,
};

const DEFAULT_PASSPHRASE_ENV: &str = "TINCTURE_RECOVER_PASSPHRASE";
const DRIVE_MANIFEST_REL_PATH: &str = ".tincture_pool/drive.toml";

#[derive(Parser, Debug)]
#[command(
    name = "tincture-recover",
    version,
    about = "Standalone MIT zero-lock-in BLAKE3 verifier and TINCENC1/2/3 disaster-recovery CLI for Tincture vaults"
)]
struct Cli {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Verify a Tincture pool drive's signed drive.toml, BLAKE3 payloads, and optional catalog.json.
    VerifyDrive {
        /// Path to the mounted drive root containing .tincture_pool/.
        #[arg(long)]
        mount: PathBuf,
    },
    /// Decrypt and BLAKE3-verify a single TINCENC1/2/3 encrypted file.
    DecryptFile {
        /// Path to the encrypted .tenc input file.
        #[arg(long)]
        input: PathBuf,
        /// Destination path for the verified plaintext output file.
        #[arg(long)]
        output: PathBuf,
        /// Optional expected 64-character hex BLAKE3 digest of the plaintext.
        #[arg(long)]
        expected_blake3: Option<String>,
        /// Environment variable containing the TINCENC decryption passphrase.
        #[arg(long, default_value = DEFAULT_PASSPHRASE_ENV)]
        passphrase_env: String,
        /// File containing the TINCENC decryption passphrase (trailing newline trimmed).
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Decrypt and list spaces and file entries from an encrypted offsite catalog manifest.
    InspectCatalog {
        /// Directory containing .tincture_manifest/catalog-latest.jsonl.tenc.
        #[arg(long)]
        vault_dir: PathBuf,
        /// Optional space slug filter.
        #[arg(long)]
        space: Option<String>,
        /// Environment variable containing the TINCENC decryption passphrase.
        #[arg(long, default_value = DEFAULT_PASSPHRASE_ENV)]
        passphrase_env: String,
        /// File containing the TINCENC decryption passphrase (trailing newline trimmed).
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Restore a full offsite vault directory tree using only catalog-latest.jsonl.tenc (zero tincture.db).
    RestoreVault {
        /// Directory containing .tincture_manifest/catalog-latest.jsonl.tenc and .tenc blobs.
        #[arg(long)]
        vault_dir: PathBuf,
        /// Destination root directory where <space_slug>/<virtual_path> files will be restored.
        #[arg(long)]
        output_dir: PathBuf,
        /// Optional space slug filter.
        #[arg(long)]
        space: Option<String>,
        /// Environment variable containing the TINCENC decryption passphrase.
        #[arg(long, default_value = DEFAULT_PASSPHRASE_ENV)]
        passphrase_env: String,
        /// File containing the TINCENC decryption passphrase (trailing newline trimmed).
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Serialize)]
struct VerifyDriveMismatch {
    path: String,
    reason: String,
}

#[derive(Debug, Clone, Serialize)]
struct VerifyDriveReport {
    ok: bool,
    mount: String,
    drive_id: Option<String>,
    volume_uuid: Option<String>,
    label: Option<String>,
    catalog_present: bool,
    files_verified: usize,
    total_bytes_verified: u64,
    catalog_entries_checked: usize,
    missing_files: Vec<String>,
    mismatched_files: Vec<VerifyDriveMismatch>,
    errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct DecryptFileReport {
    ok: bool,
    input: String,
    output: String,
    bytes_written: u64,
    blake3_hash: String,
}

#[derive(Debug, Clone, Serialize)]
struct SpaceCatalogSummary {
    space_id: String,
    space_slug: String,
    file_count: usize,
    total_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
struct InspectCatalogEntry {
    space_id: String,
    space_slug: String,
    virtual_path: String,
    size_bytes: i64,
    blake3_hash: String,
    node_id: String,
}

#[derive(Debug, Clone, Serialize)]
struct InspectCatalogReport {
    ok: bool,
    vault_dir: String,
    space_filter: Option<String>,
    spaces: Vec<SpaceCatalogSummary>,
    total_entries: usize,
    entries: Vec<InspectCatalogEntry>,
}

#[derive(Debug, Clone, Serialize)]
struct RestoredFileRecord {
    space_slug: String,
    virtual_path: String,
    output_path: String,
    bytes_written: u64,
    blake3_hash: String,
}

#[derive(Debug, Clone, Serialize)]
struct FailedRestoreRecord {
    space_slug: String,
    virtual_path: String,
    node_id: String,
    reason: String,
}

#[derive(Debug, Clone, Serialize)]
struct RestoreVaultReport {
    ok: bool,
    vault_dir: String,
    output_dir: String,
    space_filter: Option<String>,
    total_catalog_entries: usize,
    restored_count: usize,
    failed_count: usize,
    restored_files: Vec<RestoredFileRecord>,
    failed_files: Vec<FailedRestoreRecord>,
}

#[cfg(windows)]
fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &std::fs::Metadata) -> bool {
    false
}

fn strip_trailing_separators(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        out.push(comp.as_os_str());
    }
    if out.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        out
    }
}

#[cfg(target_os = "macos")]
fn normalize_macos_system_prefix(path: &Path) -> PathBuf {
    for sys_name in ["var", "tmp", "etc"] {
        let sys_prefix = Path::new("/").join(sys_name);
        if let Ok(rest) = path.strip_prefix(&sys_prefix) {
            if let Ok(link_target) = std::fs::read_link(&sys_prefix) {
                let expected = Path::new("private").join(sys_name);
                if link_target == expected || link_target == Path::new("/").join(&expected) {
                    let mut out = PathBuf::from("/private").join(sys_name);
                    if !rest.as_os_str().is_empty() {
                        out.push(rest);
                    }
                    return out;
                }
            }
        }
    }
    path.to_path_buf()
}

#[cfg(not(target_os = "macos"))]
fn normalize_macos_system_prefix(path: &Path) -> PathBuf {
    path.to_path_buf()
}

fn reject_symlink_or_reparse(path: &Path) -> Result<std::fs::Metadata> {
    let clean = strip_trailing_separators(path);
    let meta = std::fs::symlink_metadata(&clean)
        .with_context(|| format!("failed to inspect metadata for '{}'", clean.display()))?;
    if meta.file_type().is_symlink() || is_reparse_point(&meta) {
        bail!(
            "refusing symlink or reparse point at '{}'",
            clean.display()
        );
    }
    Ok(meta)
}

fn should_skip_pool_entry(name: &str) -> bool {
    name == ".DS_Store" || name == ".metadata_never_index"
}

fn resolve_passphrase(
    passphrase_env: &str,
    passphrase_file: Option<&Path>,
) -> Result<Zeroizing<String>> {
    let mut raw = if let Some(path) = passphrase_file {
        let s = path.to_string_lossy();
        if s.ends_with('/') || s.ends_with('\\') {
            bail!(
                "passphrase file '{}' must be a regular file, not a directory",
                path.display()
            );
        }
        let clean = strip_trailing_separators(path);
        let meta = reject_symlink_or_reparse(&clean)?;
        if !meta.is_file() {
            bail!(
                "passphrase file '{}' is not a regular file",
                clean.display()
            );
        }
        Zeroizing::new(std::fs::read_to_string(&clean).with_context(|| {
            format!("failed to read passphrase file '{}'", clean.display())
        })?)
    } else {
        Zeroizing::new(std::env::var(passphrase_env).with_context(|| {
            format!(
                "missing decryption passphrase: set environment variable '{passphrase_env}' or pass --passphrase-file"
            )
        })?)
    };

    let trimmed_len = raw.trim_end_matches(&['\r', '\n'][..]).len();
    raw.truncate(trimmed_len);

    if raw.is_empty() {
        bail!(
            "decryption passphrase must not be empty (checked --passphrase-file / env '{passphrase_env}')"
        );
    }

    Ok(raw)
}

fn append_recover_part_suffix(output: &Path) -> Result<PathBuf> {
    let file_name = output
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("output path '{}' has no valid file name", output.display()))?;
    let mut part_name = String::with_capacity(file_name.len() + ".recover.part".len());
    part_name.push_str(file_name);
    part_name.push_str(".recover.part");
    Ok(output.with_file_name(part_name))
}

fn validate_safe_path_component(label: &str, raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.contains('\0')
    {
        bail!("invalid {label} '{raw}'");
    }
    Ok(trimmed.to_string())
}

fn validate_id_segment(label: &str, raw: &str) -> Result<String> {
    validate_safe_path_component(label, raw)
}

fn validate_safe_slug(raw: &str) -> Result<String> {
    let slug = validate_slug(raw)?;
    if slug.contains(':') || slug.contains('\\') || slug.contains('/') || slug.contains('\0') {
        bail!("invalid space_slug '{raw}'");
    }
    Ok(slug)
}

fn ensure_non_symlink_regular_or_missing(
    path: &Path,
    label: &str,
) -> Result<Option<std::fs::Metadata>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                bail!(
                    "refusing symlink or reparse point {label} '{}'",
                    path.display()
                );
            }
            if meta.is_dir() {
                bail!(
                    "{label} '{}' already exists as a directory",
                    path.display()
                );
            }
            if !meta.is_file() {
                bail!(
                    "{label} '{}' exists and is not a regular file",
                    path.display()
                );
            }
            Ok(Some(meta))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| {
            format!("failed inspecting {label} '{}'", path.display())
        }),
    }
}

fn prepare_target_and_part(target_path: &Path, part_path: &Path) -> Result<()> {
    let _ = ensure_non_symlink_regular_or_missing(target_path, "output destination")?;
    if ensure_non_symlink_regular_or_missing(part_path, "staging file")?.is_some() {
        std::fs::remove_file(part_path).with_context(|| {
            format!(
                "failed removing stale staging file '{}'",
                part_path.display()
            )
        })?;
    }
    Ok(())
}

fn ensure_dir_no_symlink_chain(root_canonical: &Path, segments: &[&str]) -> Result<PathBuf> {
    let mut current = root_canonical.to_path_buf();
    for seg in segments {
        let safe_seg = validate_safe_path_component("path segment", seg)?;
        current.push(&safe_seg);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                    bail!(
                        "refusing symlink or reparse point directory component '{}'",
                        current.display()
                    );
                }
                if !meta.is_dir() {
                    bail!(
                        "restore path component '{}' exists and is not a directory",
                        current.display()
                    );
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                std::fs::create_dir(&current).with_context(|| {
                    format!("failed to create directory '{}'", current.display())
                })?;
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to inspect restore directory '{}'", current.display())
                });
            }
        }
    }

    let canonical_dir = std::fs::canonicalize(&current).with_context(|| {
        format!(
            "failed to canonicalize restore directory '{}'",
            current.display()
        )
    })?;
    if !canonical_dir.starts_with(root_canonical) {
        bail!(
            "restored directory '{}' escaped output root '{}'",
            canonical_dir.display(),
            root_canonical.display()
        );
    }
    Ok(canonical_dir)
}

fn ensure_output_parent_no_symlink(output: &Path) -> Result<PathBuf> {
    let raw_str = output.to_string_lossy();
    if raw_str.ends_with('/') || raw_str.ends_with('\\') {
        bail!(
            "output path '{}' must be a file path, not a directory",
            output.display()
        );
    }
    let clean_output = strip_trailing_separators(output);
    let file_name = clean_output
        .file_name()
        .ok_or_else(|| anyhow!("output path '{}' has no valid file name", output.display()))?
        .to_os_string();

    let canonical_parent = match clean_output.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            let normalized_parent = normalize_macos_system_prefix(parent);
            let mut current = PathBuf::new();
            for comp in normalized_parent.components() {
                current.push(comp.as_os_str());
                match comp {
                    std::path::Component::Prefix(_) | std::path::Component::RootDir => {
                        continue;
                    }
                    std::path::Component::CurDir => {
                        let meta = reject_symlink_or_reparse(&current)?;
                        if !meta.is_dir() {
                            bail!("output ancestor '{}' is not a directory", current.display());
                        }
                    }
                    std::path::Component::ParentDir => {
                        let meta = std::fs::symlink_metadata(&current).with_context(|| {
                            format!("failed to inspect output ancestor '{}'", current.display())
                        })?;
                        if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                            bail!(
                                "refusing symlink or reparse point ancestor '{}'",
                                current.display()
                            );
                        }
                        if !meta.is_dir() {
                            bail!("output ancestor '{}' is not a directory", current.display());
                        }
                    }
                    std::path::Component::Normal(_) => {
                        match std::fs::symlink_metadata(&current) {
                            Ok(meta) => {
                                if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                                    bail!(
                                        "refusing symlink or reparse point directory '{}'",
                                        current.display()
                                    );
                                }
                                if !meta.is_dir() {
                                    bail!(
                                        "output parent component '{}' exists and is not a directory",
                                        current.display()
                                    );
                                }
                            }
                            Err(err) if err.kind() == ErrorKind::NotFound => {
                                std::fs::create_dir(&current).with_context(|| {
                                    format!(
                                        "failed creating output parent directory '{}'",
                                        current.display()
                                    )
                                })?;
                            }
                            Err(err) => {
                                return Err(err).with_context(|| {
                                    format!(
                                        "failed inspecting output parent directory '{}'",
                                        current.display()
                                    )
                                });
                            }
                        }
                    }
                }
            }
            std::fs::canonicalize(&current).with_context(|| {
                format!(
                    "failed canonicalizing output parent '{}'",
                    current.display()
                )
            })?
        }
        _ => std::fs::canonicalize(".").context("failed canonicalizing current directory")?,
    };

    Ok(canonical_parent.join(file_name))
}

async fn walk_spaces_and_hash(
    spaces_root: &Path,
    found_files: &mut BTreeMap<String, (String, u64)>,
    total_bytes: &mut u64,
) -> Result<()> {
    let mut stack: Vec<(PathBuf, String)> = vec![(spaces_root.to_path_buf(), String::new())];
    while let Some((dir_path, rel_prefix)) = stack.pop() {
        let mut entries: Vec<(String, PathBuf)> = Vec::new();
        let read_dir = std::fs::read_dir(&dir_path)
            .with_context(|| format!("failed to read directory '{}'", dir_path.display()))?;
        for entry_res in read_dir {
            let entry = entry_res.with_context(|| {
                format!("failed reading entry inside '{}'", dir_path.display())
            })?;
            let name_os = entry.file_name();
            let name = name_os.to_str().ok_or_else(|| {
                anyhow!(
                    "non-UTF-8 path component inside '{}'",
                    dir_path.display()
                )
            })?;
            if should_skip_pool_entry(name) {
                continue;
            }
            entries.push((name.to_string(), entry.path()));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path) in entries {
            let meta = reject_symlink_or_reparse(&path)?;
            let rel_key = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };

            if meta.is_dir() {
                stack.push((path, rel_key));
            } else if meta.is_file() {
                let (digest, size) = hash_file_blake3(&path).await.with_context(|| {
                    format!("failed computing BLAKE3 for '{}'", path.display())
                })?;
                *total_bytes = total_bytes.saturating_add(size);
                found_files.insert(rel_key, (digest, size));
            } else {
                bail!("unsupported non-regular filesystem entry '{}'", path.display());
            }
        }
    }
    Ok(())
}

async fn run_verify_drive(mount: &Path) -> Result<VerifyDriveReport> {
    let mount_clean = strip_trailing_separators(mount);
    let mount = mount_clean.as_path();
    let mut report = VerifyDriveReport {
        ok: false,
        mount: mount.display().to_string(),
        drive_id: None,
        volume_uuid: None,
        label: None,
        catalog_present: false,
        files_verified: 0,
        total_bytes_verified: 0,
        catalog_entries_checked: 0,
        missing_files: Vec::new(),
        mismatched_files: Vec::new(),
        errors: Vec::new(),
    };

    if let Err(err) = reject_symlink_or_reparse(mount) {
        report.errors.push(err.to_string());
        return Ok(report);
    }

    let pool_dir = mount.join(POOL_DIR_NAME);
    if let Err(err) = reject_symlink_or_reparse(&pool_dir) {
        report.errors.push(err.to_string());
        return Ok(report);
    }

    let drive_toml_path = mount.join(DRIVE_MANIFEST_REL_PATH);
    if let Err(err) = reject_symlink_or_reparse(&drive_toml_path) {
        report.errors.push(err.to_string());
        return Ok(report);
    }

    let drive_toml_raw = match std::fs::read_to_string(&drive_toml_path) {
        Ok(raw) => raw,
        Err(err) => {
            report.errors.push(format!(
                "failed to read '{}': {err}",
                drive_toml_path.display()
            ));
            return Ok(report);
        }
    };

    let manifest = match DriveManifest::parse_and_verify_toml(&drive_toml_raw) {
        Ok(m) => m,
        Err(err) => {
            report.errors.push(format!("drive.toml verification failed: {err}"));
            return Ok(report);
        }
    };

    report.drive_id = Some(manifest.drive_id.clone());
    report.volume_uuid = Some(manifest.volume_uuid.clone());
    report.label = Some(manifest.label.clone());

    let mut found_files: BTreeMap<String, (String, u64)> = BTreeMap::new();
    let spaces_dir = pool_dir.join("spaces");
    match std::fs::symlink_metadata(&spaces_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                report.errors.push(format!(
                    "refusing symlink or reparse point at '{}'",
                    spaces_dir.display()
                ));
                return Ok(report);
            }
            if !meta.is_dir() {
                report.errors.push(format!(
                    "'{}' is not a directory",
                    spaces_dir.display()
                ));
                return Ok(report);
            }
            if let Err(err) = walk_spaces_and_hash(
                &spaces_dir,
                &mut found_files,
                &mut report.total_bytes_verified,
            )
            .await
            {
                report.errors.push(err.to_string());
                return Ok(report);
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            report
                .errors
                .push(format!("failed inspecting '{}': {err}", spaces_dir.display()));
            return Ok(report);
        }
    }

    report.files_verified = found_files.len();

    let catalog_path = mount.join(POOL_CATALOG_REL_PATH);
    match std::fs::symlink_metadata(&catalog_path) {
        Ok(meta) => {
            report.catalog_present = true;
            if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                report.errors.push(format!(
                    "refusing symlink or reparse point at '{}'",
                    catalog_path.display()
                ));
                return Ok(report);
            }
            let raw_catalog = match std::fs::read(&catalog_path) {
                Ok(b) => b,
                Err(err) => {
                    report.errors.push(format!(
                        "failed reading '{}': {err}",
                        catalog_path.display()
                    ));
                    return Ok(report);
                }
            };
            let snapshot = match decode_pool_catalog_json(&raw_catalog) {
                Ok(s) => s,
                Err(err) => {
                    report
                        .errors
                        .push(format!("invalid pool catalog.json: {err}"));
                    return Ok(report);
                }
            };

            if snapshot.drive_id != manifest.drive_id || snapshot.volume_uuid != manifest.volume_uuid
            {
                report.errors.push(format!(
                    "catalog.json identity ({}, {}) does not match drive.toml ({}, {})",
                    snapshot.drive_id, snapshot.volume_uuid, manifest.drive_id, manifest.volume_uuid
                ));
            }

            report.catalog_entries_checked = snapshot.entries.len();
            for entry in &snapshot.entries {
                let space_id = match validate_id_segment("space_id", &entry.space_id) {
                    Ok(id) => id,
                    Err(err) => {
                        report.errors.push(err.to_string());
                        continue;
                    }
                };
                if entry.virtual_path.contains(':') || entry.virtual_path.contains('\\') {
                    report.errors.push(format!(
                        "catalog.json entry '{}' has invalid virtual_path '{}'",
                        entry.node_id, entry.virtual_path
                    ));
                    continue;
                }
                let rel_vpath = entry.virtual_path.trim_start_matches('/');
                let rel_key = format!("{space_id}/{rel_vpath}");
                let display_path = format!("{POOL_DIR_NAME}/spaces/{rel_key}");

                match found_files.get(&rel_key) {
                    None => report.missing_files.push(display_path),
                    Some((actual_hash, actual_size)) => {
                        let expected_hash = entry.blake3_hash.to_ascii_lowercase();
                        let expected_size = entry.size_bytes as u64;
                        if *actual_hash != expected_hash || *actual_size != expected_size {
                            report.mismatched_files.push(VerifyDriveMismatch {
                                path: display_path,
                                reason: format!(
                                    "digest/size mismatch: expected blake3={expected_hash} size={expected_size}, got blake3={actual_hash} size={actual_size}"
                                ),
                            });
                        }
                    }
                }
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            report.errors.push(format!(
                "failed inspecting '{}': {err}",
                catalog_path.display()
            ));
            return Ok(report);
        }
    }

    report.ok = report.errors.is_empty()
        && report.missing_files.is_empty()
        && report.mismatched_files.is_empty();
    Ok(report)
}

async fn run_decrypt_file(
    input: &Path,
    output: &Path,
    expected_blake3: Option<&str>,
    passphrase: &str,
) -> Result<DecryptFileReport> {
    let input_clean = strip_trailing_separators(input);
    let input_meta = reject_symlink_or_reparse(&input_clean)?;
    if !input_meta.is_file() {
        bail!("input '{}' is not a regular file", input_clean.display());
    }
    let resolved_output = ensure_output_parent_no_symlink(output)?;
    let part_path = append_recover_part_suffix(&resolved_output)?;
    prepare_target_and_part(&resolved_output, &part_path)?;

    let normalized_expected = expected_blake3.map(|h| h.trim().to_ascii_lowercase());

    let result = decrypt_file_tincenc_verified(
        &input_clean,
        &part_path,
        passphrase,
        normalized_expected.as_deref(),
    )
    .await;

    let (bytes_written, blake3_hash) = match result {
        Ok(res) => res,
        Err(err) => {
            let _ = tokio::fs::remove_file(&part_path).await;
            return Err(anyhow!(
                "failed to decrypt '{}': {err}",
                input_clean.display()
            ));
        }
    };

    if let Err(err) = tokio::fs::rename(&part_path, &resolved_output).await {
        let _ = tokio::fs::remove_file(&part_path).await;
        return Err(err).with_context(|| {
            format!(
                "failed renaming '{}' to '{}'",
                part_path.display(),
                resolved_output.display()
            )
        });
    }

    Ok(DecryptFileReport {
        ok: true,
        input: input_clean.display().to_string(),
        output: resolved_output.display().to_string(),
        bytes_written,
        blake3_hash,
    })
}

async fn load_catalog_filtered(
    vault_dir: &Path,
    space_filter: Option<&str>,
    passphrase: &str,
) -> Result<(Option<String>, Vec<OffsiteCatalogEntry>)> {
    let vault_clean = strip_trailing_separators(vault_dir);
    reject_symlink_or_reparse(&vault_clean)?;
    let catalog_path = vault_clean.join(OFFSITE_CATALOG_REL_PATH);
    if let Some(parent) = catalog_path.parent() {
        reject_symlink_or_reparse(parent)?;
    }
    reject_symlink_or_reparse(&catalog_path)?;

    let entries = decrypt_offsite_catalog_file(&catalog_path, passphrase)
        .await
        .with_context(|| {
            format!(
                "failed decrypting offsite catalog '{}'",
                catalog_path.display()
            )
        })?;

    let normalized_filter = match space_filter {
        Some(raw) => Some(validate_safe_slug(raw)?),
        None => None,
    };

    let filtered = match &normalized_filter {
        Some(slug) => entries
            .into_iter()
            .filter(|e| e.space_slug == *slug)
            .collect(),
        None => entries,
    };

    Ok((normalized_filter, filtered))
}

async fn run_inspect_catalog(
    vault_dir: &Path,
    space_filter: Option<&str>,
    passphrase: &str,
) -> Result<InspectCatalogReport> {
    let (normalized_filter, entries) =
        load_catalog_filtered(vault_dir, space_filter, passphrase).await?;

    let mut space_map: BTreeMap<String, SpaceCatalogSummary> = BTreeMap::new();
    let mut listed = Vec::with_capacity(entries.len());

    for entry in entries {
        let summary = space_map
            .entry(entry.space_slug.clone())
            .or_insert_with(|| SpaceCatalogSummary {
                space_id: entry.space_id.clone(),
                space_slug: entry.space_slug.clone(),
                file_count: 0,
                total_bytes: 0,
            });
        summary.file_count += 1;
        summary.total_bytes = summary.total_bytes.saturating_add(entry.size_bytes.max(0) as u64);

        listed.push(InspectCatalogEntry {
            space_id: entry.space_id,
            space_slug: entry.space_slug,
            virtual_path: entry.virtual_path,
            size_bytes: entry.size_bytes,
            blake3_hash: entry.blake3_hash,
            node_id: entry.node_id,
        });
    }

    Ok(InspectCatalogReport {
        ok: true,
        vault_dir: vault_dir.display().to_string(),
        space_filter: normalized_filter,
        spaces: space_map.into_values().collect(),
        total_entries: listed.len(),
        entries: listed,
    })
}

fn resolve_encrypted_blob_path(vault_dir: &Path, space_id: &str, node_id: &str) -> Result<PathBuf> {
    let nested_space_dir = vault_dir.join(space_id);
    let nested_blob = nested_space_dir.join(format!("{node_id}.tenc"));
    match std::fs::symlink_metadata(&nested_blob) {
        Ok(meta) => {
            reject_symlink_or_reparse(&nested_space_dir)?;
            if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                bail!(
                    "refusing symlink or reparse point blob '{}'",
                    nested_blob.display()
                );
            }
            if !meta.is_file() {
                bail!("blob '{}' is not a regular file", nested_blob.display());
            }
            return Ok(nested_blob);
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| {
                format!("failed inspecting blob '{}'", nested_blob.display())
            });
        }
    }

    let flat_blob = vault_dir.join(format!("{node_id}.tenc"));
    match std::fs::symlink_metadata(&flat_blob) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                bail!(
                    "refusing symlink or reparse point blob '{}'",
                    flat_blob.display()
                );
            }
            if !meta.is_file() {
                bail!("blob '{}' is not a regular file", flat_blob.display());
            }
            Ok(flat_blob)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            bail!(
                "missing encrypted blob: checked '{}' and '{}'",
                nested_blob.display(),
                flat_blob.display()
            )
        }
        Err(err) => Err(err)
            .with_context(|| format!("failed inspecting blob '{}'", flat_blob.display())),
    }
}

async fn restore_single_catalog_entry(
    vault_dir: &Path,
    output_root_canonical: &Path,
    entry: &OffsiteCatalogEntry,
    passphrase: &str,
) -> Result<RestoredFileRecord> {
    let space_id = validate_id_segment("space_id", &entry.space_id)?;
    let node_id = validate_id_segment("node_id", &entry.node_id)?;
    let space_slug = validate_safe_slug(&entry.space_slug)?;
    if entry.virtual_path.contains(':') || entry.virtual_path.contains('\\') {
        bail!(
            "catalog entry '{}' virtual_path '{}' contains forbidden ':' or '\\\\'",
            entry.node_id,
            entry.virtual_path
        );
    }
    let norm_vpath = normalize_virtual_path(&entry.virtual_path)?;
    if norm_vpath == "/" {
        bail!("catalog entry '{}' has invalid root virtual_path '/'", entry.node_id);
    }

    let enc_blob = resolve_encrypted_blob_path(vault_dir, &space_id, &node_id)?;

    let (parent_vpath, raw_file_name) = split_parent_and_name(&norm_vpath)?
        .ok_or_else(|| anyhow!("virtual_path '{norm_vpath}' has no file name"))?;
    let file_name = validate_safe_path_component("file_name", &raw_file_name)?;

    let space_dir_canonical = ensure_dir_no_symlink_chain(output_root_canonical, &[&space_slug])?;
    let parent_segments: Vec<&str> = parent_vpath
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    let target_parent_canonical =
        ensure_dir_no_symlink_chain(&space_dir_canonical, &parent_segments)?;
    if !target_parent_canonical.starts_with(output_root_canonical)
        || !target_parent_canonical.starts_with(&space_dir_canonical)
    {
        bail!(
            "target parent '{}' escaped space root '{}'",
            target_parent_canonical.display(),
            space_dir_canonical.display()
        );
    }

    let target_path = target_parent_canonical.join(&file_name);
    if !target_path.starts_with(output_root_canonical)
        || !target_path.starts_with(&space_dir_canonical)
    {
        bail!(
            "target path '{}' escaped output root '{}'",
            target_path.display(),
            output_root_canonical.display()
        );
    }

    let part_path = append_recover_part_suffix(&target_path)?;
    prepare_target_and_part(&target_path, &part_path)?;
    let expected_blake3 = entry.blake3_hash.trim().to_ascii_lowercase();

    let (bytes_written, actual_blake3) = match decrypt_file_tincenc_verified(
        &enc_blob,
        &part_path,
        passphrase,
        Some(&expected_blake3),
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            let _ = tokio::fs::remove_file(&part_path).await;
            return Err(anyhow!(
                "decrypt/verify failed for '{}' ({}): {err}",
                norm_vpath,
                enc_blob.display()
            ));
        }
    };

    if let Err(err) = tokio::fs::rename(&part_path, &target_path).await {
        let _ = tokio::fs::remove_file(&part_path).await;
        return Err(err).with_context(|| {
            format!(
                "failed finalizing restored file '{}'",
                target_path.display()
            )
        });
    }

    Ok(RestoredFileRecord {
        space_slug,
        virtual_path: norm_vpath,
        output_path: target_path.display().to_string(),
        bytes_written,
        blake3_hash: actual_blake3,
    })
}

async fn run_restore_vault(
    vault_dir: &Path,
    output_dir: &Path,
    space_filter: Option<&str>,
    passphrase: &str,
) -> Result<RestoreVaultReport> {
    let vault_clean = strip_trailing_separators(vault_dir);
    let output_clean = strip_trailing_separators(output_dir);
    let (normalized_filter, entries) =
        load_catalog_filtered(&vault_clean, space_filter, passphrase).await?;

    match std::fs::symlink_metadata(&output_clean) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                bail!(
                    "refusing symlink or reparse point output directory '{}'",
                    output_clean.display()
                );
            }
            if !meta.is_dir() {
                bail!(
                    "output_dir '{}' exists and is not a directory",
                    output_clean.display()
                );
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            std::fs::create_dir_all(&output_clean).with_context(|| {
                format!(
                    "failed creating output directory '{}'",
                    output_clean.display()
                )
            })?;
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed inspecting output directory '{}'",
                    output_clean.display()
                )
            });
        }
    }

    let output_root_canonical = std::fs::canonicalize(&output_clean).with_context(|| {
        format!(
            "failed canonicalizing output directory '{}'",
            output_clean.display()
        )
    })?;

    let mut restored_files = Vec::new();
    let mut failed_files = Vec::new();
    let total_catalog_entries = entries.len();

    for entry in &entries {
        match restore_single_catalog_entry(
            &vault_clean,
            &output_root_canonical,
            entry,
            passphrase,
        )
        .await
        {
            Ok(rec) => restored_files.push(rec),
            Err(err) => failed_files.push(FailedRestoreRecord {
                space_slug: entry.space_slug.clone(),
                virtual_path: entry.virtual_path.clone(),
                node_id: entry.node_id.clone(),
                reason: err.to_string(),
            }),
        }
    }

    let ok = failed_files.is_empty();
    Ok(RestoreVaultReport {
        ok,
        vault_dir: vault_dir.display().to_string(),
        output_dir: output_root_canonical.display().to_string(),
        space_filter: normalized_filter,
        total_catalog_entries,
        restored_count: restored_files.len(),
        failed_count: failed_files.len(),
        restored_files,
        failed_files,
    })
}

fn print_verify_drive_human(report: &VerifyDriveReport) {
    println!(
        "Drive verification: {} ({})",
        if report.ok { "PASS" } else { "FAIL" },
        report.mount
    );
    if let (Some(id), Some(uuid), Some(label)) =
        (&report.drive_id, &report.volume_uuid, &report.label)
    {
        println!("  drive_id: {id}  volume_uuid: {uuid}  label: {label}");
    }
    println!(
        "  files verified: {} ({} bytes), catalog.json present: {}, catalog entries checked: {}",
        report.files_verified,
        report.total_bytes_verified,
        report.catalog_present,
        report.catalog_entries_checked
    );
    for missing in &report.missing_files {
        eprintln!("  MISSING: {missing}");
    }
    for mismatch in &report.mismatched_files {
        eprintln!("  CORRUPTED: {} ({})", mismatch.path, mismatch.reason);
    }
    for err in &report.errors {
        eprintln!("  ERROR: {err}");
    }
}

fn print_inspect_catalog_human(report: &InspectCatalogReport) {
    println!(
        "Offsite catalog ({}) — {} entries across {} space(s):",
        report.vault_dir,
        report.total_entries,
        report.spaces.len()
    );
    for sp in &report.spaces {
        println!(
            "  SPACE {} (id={}): {} file(s), {} bytes",
            sp.space_slug, sp.space_id, sp.file_count, sp.total_bytes
        );
    }
    for entry in &report.entries {
        println!(
            "  {} {}  {} bytes  blake3={}  node={}",
            entry.space_slug,
            entry.virtual_path,
            entry.size_bytes,
            entry.blake3_hash,
            entry.node_id
        );
    }
}

fn print_restore_vault_human(report: &RestoreVaultReport) {
    println!(
        "Vault restore: {} ({} -> {})",
        if report.ok { "PASS" } else { "FAIL" },
        report.vault_dir,
        report.output_dir
    );
    println!(
        "  restored: {}/{}  failed: {}",
        report.restored_count, report.total_catalog_entries, report.failed_count
    );
    for rec in &report.restored_files {
        println!(
            "  OK {} {} ({} bytes, blake3={})",
            rec.space_slug, rec.virtual_path, rec.bytes_written, rec.blake3_hash
        );
    }
    for fail in &report.failed_files {
        eprintln!(
            "  FAIL {} {} (node={}): {}",
            fail.space_slug, fail.virtual_path, fail.node_id, fail.reason
        );
    }
}

async fn run(cli: Cli) -> Result<i32> {
    match cli.command {
        Commands::VerifyDrive { mount } => {
            let report = run_verify_drive(&mount).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_verify_drive_human(&report);
            }
            Ok(if report.ok { 0 } else { 1 })
        }
        Commands::DecryptFile {
            input,
            output,
            expected_blake3,
            passphrase_env,
            passphrase_file,
        } => {
            let passphrase = resolve_passphrase(&passphrase_env, passphrase_file.as_deref())?;
            let report =
                run_decrypt_file(&input, &output, expected_blake3.as_deref(), &passphrase).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Decrypted {} -> {} ({} bytes, blake3={})",
                    report.input, report.output, report.bytes_written, report.blake3_hash
                );
            }
            Ok(0)
        }
        Commands::InspectCatalog {
            vault_dir,
            space,
            passphrase_env,
            passphrase_file,
        } => {
            let passphrase = resolve_passphrase(&passphrase_env, passphrase_file.as_deref())?;
            let report =
                run_inspect_catalog(&vault_dir, space.as_deref(), &passphrase).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_inspect_catalog_human(&report);
            }
            Ok(0)
        }
        Commands::RestoreVault {
            vault_dir,
            output_dir,
            space,
            passphrase_env,
            passphrase_file,
        } => {
            let passphrase = resolve_passphrase(&passphrase_env, passphrase_file.as_deref())?;
            let report =
                run_restore_vault(&vault_dir, &output_dir, space.as_deref(), &passphrase).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_restore_vault_human(&report);
            }
            Ok(if report.ok { 0 } else { 1 })
        }
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let json_mode = cli.json;
    match run(cli).await {
        Ok(code) => {
            if code != 0 {
                std::process::exit(code);
            }
        }
        Err(err) => {
            if json_mode {
                let payload = serde_json::json!({
                    "ok": false,
                    "error": format!("{err:#}"),
                });
                eprintln!("{payload}");
            } else {
                eprintln!("error: {err:#}");
            }
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use tincture_core::{
        encode_pool_catalog_json, encrypt_file_tincenc3_with_params,
        encrypt_offsite_catalog_tincenc3_with_params, hash_bytes_blake3, PoolCatalogFileEntry,
        PoolCatalogSnapshot,
    };

    fn write_valid_drive(mount: &Path) -> (DriveManifest, PathBuf) {
        let pool_dir = mount.join(POOL_DIR_NAME);
        let space_dir = pool_dir.join("spaces").join("sp-001").join("Day1");
        std::fs::create_dir_all(&space_dir).unwrap();

        let manifest = DriveManifest::new(
            "drv-recover-1".to_string(),
            "UUID-RECOVER-1".to_string(),
            "VaultA".to_string(),
            1_700_000_000_000,
        );
        std::fs::write(
            mount.join(DRIVE_MANIFEST_REL_PATH),
            manifest.to_toml_string().unwrap(),
        )
        .unwrap();

        let file_path = space_dir.join("A001.MOV");
        let payload = b"Tincture verify-drive payload bytes";
        std::fs::write(&file_path, payload).unwrap();
        std::fs::write(pool_dir.join(".DS_Store"), b"ignored").unwrap();
        std::fs::write(space_dir.join(".metadata_never_index"), b"").unwrap();

        let catalog = PoolCatalogSnapshot {
            schema_version: 1,
            drive_id: manifest.drive_id.clone(),
            volume_uuid: manifest.volume_uuid.clone(),
            label: manifest.label.clone(),
            generated_at: 1_700_000_000_123,
            entries: vec![PoolCatalogFileEntry {
                node_id: "node-1".to_string(),
                space_id: "sp-001".to_string(),
                space_slug: "dailies".to_string(),
                virtual_path: "/Day1/A001.MOV".to_string(),
                size_bytes: payload.len() as i64,
                blake3_hash: hash_bytes_blake3(payload),
                quick_blake3: None,
                version_seq: 1,
                origin_device_id: None,
                mtime_unix_ms: 1_700_000_000_100,
            }],
        };
        std::fs::write(
            mount.join(POOL_CATALOG_REL_PATH),
            encode_pool_catalog_json(&catalog).unwrap(),
        )
        .unwrap();

        (manifest, file_path)
    }

    #[tokio::test]
    async fn verify_drive_passes_valid_and_detects_corruption_and_tampered_manifest() {
        let tmp = TempDir::new().unwrap();
        let (_manifest, file_path) = write_valid_drive(tmp.path());

        let ok_report = run_verify_drive(tmp.path()).await.unwrap();
        assert!(ok_report.ok, "expected valid drive report: {ok_report:?}");
        assert_eq!(ok_report.files_verified, 1);
        assert_eq!(ok_report.catalog_entries_checked, 1);
        assert!(ok_report.missing_files.is_empty());
        assert!(ok_report.mismatched_files.is_empty());

        // Corrupt payload bytes on disk -> catalog cross-check catches mismatch
        std::fs::write(&file_path, b"CORRUPT verify-drive payload bytes!").unwrap();
        let corrupt_report = run_verify_drive(tmp.path()).await.unwrap();
        assert!(!corrupt_report.ok);
        assert_eq!(corrupt_report.mismatched_files.len(), 1);

        // Restore valid bytes, then tamper drive.toml -> signature check fails
        std::fs::write(&file_path, b"Tincture verify-drive payload bytes").unwrap();
        let toml_path = tmp.path().join(DRIVE_MANIFEST_REL_PATH);
        let tampered = std::fs::read_to_string(&toml_path)
            .unwrap()
            .replace("drv-recover-1", "drv-tampered");
        std::fs::write(&toml_path, tampered).unwrap();
        let tampered_report = run_verify_drive(tmp.path()).await.unwrap();
        assert!(!tampered_report.ok);
        assert!(!tampered_report.errors.is_empty());
    }

    #[tokio::test]
    async fn decrypt_file_restores_tincenc3_verifies_blake3_and_cleans_part_on_error() {
        let tmp = TempDir::new().unwrap();
        let src_plain = tmp.path().join("hero.bin");
        let enc_path = tmp.path().join("hero.bin.tenc");
        let out_path = tmp.path().join("restored/hero.bin");
        let payload = vec![0x5Au8; 64 * 1024 + 321];
        std::fs::write(&src_plain, &payload).unwrap();
        let expected_hash = hash_bytes_blake3(&payload);

        encrypt_file_tincenc3_with_params(&src_plain, &enc_path, "correct-horse", 32, 16 * 1024)
            .await
            .unwrap();

        let report =
            run_decrypt_file(&enc_path, &out_path, Some(&expected_hash), "correct-horse")
                .await
                .unwrap();
        assert!(report.ok);
        assert_eq!(report.blake3_hash, expected_hash);
        assert_eq!(std::fs::read(&out_path).unwrap(), payload);
        assert!(!append_recover_part_suffix(&out_path).unwrap().exists());

        // Wrong passphrase must fail without creating destination or leaving .recover.part
        let bad_out = tmp.path().join("restored/bad.bin");
        let bad_err =
            run_decrypt_file(&enc_path, &bad_out, Some(&expected_hash), "wrong-horse").await;
        assert!(bad_err.is_err());
        assert!(!bad_out.exists());
        assert!(!append_recover_part_suffix(&bad_out).unwrap().exists());
    }

    #[tokio::test]
    async fn inspect_and_restore_vault_rebuilds_tree_without_db_and_rejects_tamper_and_symlinks() {
        let tmp = TempDir::new().unwrap();
        let staging = tmp.path().join("staging");
        let vault_dir = tmp.path().join("vault");
        let out_dir = tmp.path().join("restored_vault");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::create_dir_all(vault_dir.join(".tincture_manifest")).unwrap();

        let pass = "vault-recovery-pass";
        let clip_bytes = b"4K Apple ProRes test stream".repeat(120);
        let note_bytes = b"Sidecar production notes\n";

        let clip_plain = staging.join("clip.mov");
        let note_plain = staging.join("notes.txt");
        std::fs::write(&clip_plain, &clip_bytes).unwrap();
        std::fs::write(&note_plain, note_bytes).unwrap();

        // Store first blob in nested <space_id>/<node_id>.tenc and second in flattened <node_id>.tenc
        let nested_blob = vault_dir.join("sp-dailies").join("node-clip.tenc");
        let flat_blob = vault_dir.join("node-note.tenc");
        encrypt_file_tincenc3_with_params(&clip_plain, &nested_blob, pass, 32, 1024)
            .await
            .unwrap();
        encrypt_file_tincenc3_with_params(&note_plain, &flat_blob, pass, 32, 1024)
            .await
            .unwrap();

        let entries = vec![
            OffsiteCatalogEntry {
                node_id: "node-clip".to_string(),
                space_id: "sp-dailies".to_string(),
                space_slug: "dailies".to_string(),
                virtual_path: "/Day1/CamA/A001.MOV".to_string(),
                size_bytes: clip_bytes.len() as i64,
                blake3_hash: hash_bytes_blake3(&clip_bytes),
                quick_blake3: None,
                mtime_unix_ms: 1_700_000_000_001,
            },
            OffsiteCatalogEntry {
                node_id: "node-note".to_string(),
                space_id: "sp-notes".to_string(),
                space_slug: "notes".to_string(),
                virtual_path: "/README.txt".to_string(),
                size_bytes: note_bytes.len() as i64,
                blake3_hash: hash_bytes_blake3(note_bytes),
                quick_blake3: None,
                mtime_unix_ms: 1_700_000_000_002,
            },
        ];
        let sealed_catalog =
            encrypt_offsite_catalog_tincenc3_with_params(&entries, pass, 32, 1024).unwrap();
        std::fs::write(vault_dir.join(OFFSITE_CATALOG_REL_PATH), sealed_catalog).unwrap();

        let inspected = run_inspect_catalog(&vault_dir, None, pass).await.unwrap();
        assert_eq!(inspected.total_entries, 2);
        assert_eq!(inspected.spaces.len(), 2);

        let restored = run_restore_vault(&vault_dir, &out_dir, None, pass)
            .await
            .unwrap();
        assert!(restored.ok, "expected clean restore: {restored:?}");
        assert_eq!(restored.restored_count, 2);
        assert_eq!(
            std::fs::read(out_dir.join("dailies/Day1/CamA/A001.MOV")).unwrap(),
            clip_bytes
        );
        assert_eq!(
            std::fs::read(out_dir.join("notes/README.txt")).unwrap(),
            note_bytes
        );

        // Tamper one .tenc blob -> restore fails cleanly with failed_count == 1
        let mut tampered_blob = std::fs::read(&nested_blob).unwrap();
        let last_idx = tampered_blob.len() - 1;
        tampered_blob[last_idx] ^= 0xFF;
        std::fs::write(&nested_blob, tampered_blob).unwrap();
        let tampered_out = tmp.path().join("tampered_out");
        let tampered_res = run_restore_vault(&vault_dir, &tampered_out, Some("dailies"), pass)
            .await
            .unwrap();
        assert!(!tampered_res.ok);
        assert_eq!(tampered_res.failed_count, 1);

        // Symlink escape under output-dir must be refused
        #[cfg(unix)]
        {
            let escape_target = tmp.path().join("outside_escape");
            std::fs::create_dir_all(&escape_target).unwrap();
            let symlink_out = tmp.path().join("symlink_out");
            std::fs::create_dir_all(&symlink_out).unwrap();
            std::os::unix::fs::symlink(&escape_target, symlink_out.join("notes")).unwrap();

            let sym_res = run_restore_vault(&vault_dir, &symlink_out, Some("notes"), pass)
                .await
                .unwrap();
            assert!(!sym_res.ok);
            assert_eq!(sym_res.failed_count, 1);
            assert!(!escape_target.join("README.txt").exists());
        }
    }

    #[test]
    fn open_core_manifests_enforce_mit_license_and_zero_proprietary_deps() {
        let recover_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let repo_root = recover_dir.parent().unwrap().parent().unwrap();

        let core_toml =
            std::fs::read_to_string(repo_root.join("crates/tincture-core/Cargo.toml")).unwrap();
        let recover_toml =
            std::fs::read_to_string(recover_dir.join("Cargo.toml")).unwrap();

        for (name, toml_text) in [
            ("crates/tincture-core/Cargo.toml", core_toml),
            ("apps/tincture-recover/Cargo.toml", recover_toml),
        ] {
            assert!(
                toml_text.contains("license = \"MIT\""),
                "{name} must explicitly declare license = \"MIT\""
            );
            for forbidden in [
                "tincture-db",
                "tincture-storage",
                "tincture-gateway",
                "tincture-mcp",
                "axum",
                "dav-server",
                "reqwest",
            ] {
                assert!(
                    !toml_text.contains(forbidden),
                    "{name} must NOT depend on proprietary/orchestration crate '{forbidden}'"
                );
            }
        }
    }

    #[tokio::test]
    async fn decrypt_file_refuses_symlinked_parent_without_creating_subdirs_and_refuses_part_symlink() {
        let tmp = TempDir::new().unwrap();
        let src_plain = tmp.path().join("secret.bin");
        let enc_path = tmp.path().join("secret.bin.tenc");
        let payload = b"confidential payload";
        std::fs::write(&src_plain, payload).unwrap();
        let digest = hash_bytes_blake3(payload);
        encrypt_file_tincenc3_with_params(&src_plain, &enc_path, "pass123", 32, 1024)
            .await
            .unwrap();

        #[cfg(unix)]
        {
            let outside_dir = tmp.path().join("outside_target");
            std::fs::create_dir_all(&outside_dir).unwrap();
            let symlink_parent = tmp.path().join("symlink_parent");
            std::os::unix::fs::symlink(&outside_dir, &symlink_parent).unwrap();

            let escape_out = symlink_parent.join("nested_new_dir/out.bin");
            let err = run_decrypt_file(&enc_path, &escape_out, Some(&digest), "pass123")
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("symlink"),
                "expected symlink error, got: {err}"
            );
            assert!(
                !outside_dir.join("nested_new_dir").exists(),
                "must NOT create subdirectories inside symlink target"
            );

            // Pre-existing symlink at .recover.part must be refused without touching target
            let real_dir = tmp.path().join("real_out_dir");
            std::fs::create_dir_all(&real_dir).unwrap();
            let out_file = real_dir.join("out.bin");
            let part_link = append_recover_part_suffix(&out_file).unwrap();
            let sentinel = outside_dir.join("sentinel.txt");
            std::fs::write(&sentinel, b"untouched").unwrap();
            std::os::unix::fs::symlink(&sentinel, &part_link).unwrap();

            let part_err = run_decrypt_file(&enc_path, &out_file, Some(&digest), "pass123")
                .await
                .unwrap_err();
            assert!(
                part_err.to_string().contains("symlink"),
                "expected .recover.part symlink error, got: {part_err}"
            );
            assert_eq!(std::fs::read(&sentinel).unwrap(), b"untouched");
            assert!(!out_file.exists());
        }
    }

    #[tokio::test]
    async fn restore_vault_rejects_colon_drive_prefix_and_preexisting_part_symlink() {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");
        let out_dir = tmp.path().join("out");
        std::fs::create_dir_all(vault_dir.join(".tincture_manifest")).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();

        let pass = "colon-guard-pass";
        let plain = tmp.path().join("plain.txt");
        let bytes = b"hello drive prefix guard";
        std::fs::write(&plain, bytes).unwrap();
        let digest = hash_bytes_blake3(bytes);

        let blob = vault_dir.join("node-ok.tenc");
        encrypt_file_tincenc3_with_params(&plain, &blob, pass, 32, 1024)
            .await
            .unwrap();

        // 1. Colon in node_id / space_id / virtual_path must be rejected
        let bad_node_entry = OffsiteCatalogEntry {
            node_id: "C:evil".to_string(),
            space_id: "sp-ok".to_string(),
            space_slug: "notes".to_string(),
            virtual_path: "/ok.txt".to_string(),
            size_bytes: bytes.len() as i64,
            blake3_hash: digest.clone(),
            quick_blake3: None,
            mtime_unix_ms: 1_700_000_000_001,
        };
        let bad_vpath_entry = OffsiteCatalogEntry {
            node_id: "node-ok".to_string(),
            space_id: "sp-ok".to_string(),
            space_slug: "notes".to_string(),
            virtual_path: "/C:/evil.txt".to_string(),
            size_bytes: bytes.len() as i64,
            blake3_hash: digest.clone(),
            quick_blake3: None,
            mtime_unix_ms: 1_700_000_000_002,
        };
        let good_entry = OffsiteCatalogEntry {
            node_id: "node-ok".to_string(),
            space_id: "sp-ok".to_string(),
            space_slug: "notes".to_string(),
            virtual_path: "/good.txt".to_string(),
            size_bytes: bytes.len() as i64,
            blake3_hash: digest,
            quick_blake3: None,
            mtime_unix_ms: 1_700_000_000_003,
        };

        let out_canon = std::fs::canonicalize(&out_dir).unwrap();
        let err1 = restore_single_catalog_entry(&vault_dir, &out_canon, &bad_node_entry, pass)
            .await
            .unwrap_err();
        assert!(err1.to_string().contains("invalid node_id"));

        let err2 = restore_single_catalog_entry(&vault_dir, &out_canon, &bad_vpath_entry, pass)
            .await
            .unwrap_err();
        assert!(err2.to_string().contains(':'));

        // 2. Pre-existing symlink at .recover.part must be refused in restore_vault
        #[cfg(unix)]
        {
            let space_dir = out_canon.join("notes");
            std::fs::create_dir_all(&space_dir).unwrap();
            let target_file = space_dir.join("good.txt");
            let part_link = append_recover_part_suffix(&target_file).unwrap();
            let victim = tmp.path().join("victim.txt");
            std::fs::write(&victim, b"safe").unwrap();
            std::os::unix::fs::symlink(&victim, &part_link).unwrap();

            let sealed =
                encrypt_offsite_catalog_tincenc3_with_params(&[good_entry], pass, 32, 1024)
                    .unwrap();
            std::fs::write(vault_dir.join(OFFSITE_CATALOG_REL_PATH), sealed).unwrap();

            let res = run_restore_vault(&vault_dir, &out_dir, None, pass)
                .await
                .unwrap();
            assert!(!res.ok);
            assert_eq!(res.failed_count, 1);
            assert!(res.failed_files[0].reason.contains("symlink"));
            assert_eq!(std::fs::read(&victim).unwrap(), b"safe");
            assert!(!target_file.exists());
        }
    }
}
