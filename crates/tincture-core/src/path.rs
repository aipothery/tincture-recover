use crate::error::{Result, TinctureError};
use crate::types::POOL_DIR_NAME;

/// Normalizes a virtual path inside a space to canonical leading-slash form
/// (e.g. `""` -> `"/"`, `"2026-12-Shoot//A001.MOV/"` -> `"/2026-12-Shoot/A001.MOV"`).
/// Rejects path traversal (`..`), null bytes, and backslashes.
pub fn normalize_virtual_path(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(TinctureError::InvalidPath(
            "path contains NUL byte".to_string(),
        ));
    }
    if raw.contains('\\') {
        return Err(TinctureError::InvalidPath(
            "backslashes are not permitted in virtual paths".to_string(),
        ));
    }

    let mut segments = Vec::new();
    for part in raw.split('/') {
        match part {
            "" | "." => continue,
            ".." => {
                return Err(TinctureError::InvalidPath(format!(
                    "parent directory traversal ('..') is forbidden: {raw}"
                )));
            }
            seg => segments.push(seg),
        }
    }

    if segments.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", segments.join("/")))
    }
}

/// Splits a normalized virtual path into `(parent_virtual_path, name)`.
/// Returns `Ok(None)` for `"/"`.
pub fn split_parent_and_name(virtual_path: &str) -> Result<Option<(String, String)>> {
    let norm = normalize_virtual_path(virtual_path)?;
    if norm == "/" {
        return Ok(None);
    }

    match norm.rfind('/') {
        Some(0) => Ok(Some(("/".to_string(), norm[1..].to_string()))),
        Some(idx) => Ok(Some((norm[..idx].to_string(), norm[idx + 1..].to_string()))),
        None => unreachable!("normalized path always begins with '/'"),
    }
}

/// Returns all intermediate directory paths from shallowest to deepest (excluding `"/"` and the leaf itself).
/// Example: `"/2026-12-Shoot/CamA/A001.MOV"` -> `["/2026-12-Shoot", "/2026-12-Shoot/CamA"]`.
pub fn ancestor_dir_paths(virtual_path: &str) -> Result<Vec<String>> {
    let norm = normalize_virtual_path(virtual_path)?;
    if norm == "/" {
        return Ok(Vec::new());
    }

    let parts: Vec<&str> = norm.trim_start_matches('/').split('/').collect();
    if parts.len() <= 1 {
        return Ok(Vec::new());
    }

    let mut dirs = Vec::with_capacity(parts.len() - 1);
    let mut current = String::new();
    for seg in &parts[..parts.len() - 1] {
        current.push('/');
        current.push_str(seg);
        dirs.push(current.clone());
    }
    Ok(dirs)
}

/// Builds the human-readable relative path inside an adopted APFS volume:
/// `.tincture_pool/spaces/<space_id>/<relative_path>`
pub fn relative_pool_disk_path(space_id: &str, virtual_path: &str) -> Result<String> {
    if space_id.is_empty() || space_id.contains('/') || space_id.contains("..") {
        return Err(TinctureError::InvalidPath(format!(
            "invalid space_id '{space_id}'"
        )));
    }
    let norm = normalize_virtual_path(virtual_path)?;
    let rel = norm.trim_start_matches('/');
    if rel.is_empty() {
        Ok(format!("{POOL_DIR_NAME}/spaces/{space_id}"))
    } else {
        Ok(format!("{POOL_DIR_NAME}/spaces/{space_id}/{rel}"))
    }
}

/// Validates and normalizes a URL/mount-safe space slug (`[a-z0-9][a-z0-9-_]{0,62}`).
pub fn validate_slug(raw: &str) -> Result<String> {
    let slug = raw.trim().to_ascii_lowercase();
    if slug.is_empty() || slug.len() > 63 {
        return Err(TinctureError::InvalidSlug(raw.to_string()));
    }
    let mut chars = slug.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(TinctureError::InvalidSlug(raw.to_string()));
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_') {
        return Err(TinctureError::InvalidSlug(raw.to_string()));
    }
    Ok(slug)
}
