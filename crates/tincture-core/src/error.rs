use thiserror::Error;

#[derive(Debug, Error)]
pub enum TinctureError {
    #[error("invalid virtual path: {0}")]
    InvalidPath(String),

    #[error("invalid slug '{0}': use lowercase letters, digits, hyphens, or underscores")]
    InvalidSlug(String),

    #[error(
        "hard quota exceeded for space '{space_slug}': limit {hard_quota_bytes} bytes, requested total {projected_bytes} bytes"
    )]
    QuotaExceeded {
        space_slug: String,
        hard_quota_bytes: i64,
        projected_bytes: i64,
    },

    #[error("no eligible online drive with sufficient headroom: {0}")]
    NoEligibleDrive(String),

    #[error("drive at '{mount_path}' uses unsupported filesystem '{fs_type}' (APFS required)")]
    DriveNotApfs { mount_path: String, fs_type: String },

    #[error("physical drive(s) offline for '{0}'")]
    DriveOffline(String),

    #[error("active file lease conflict: {0}")]
    LeaseConflict(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("already exists: {0}")]
    AlreadyExists(String),

    #[error("BLAKE3 integrity mismatch: expected {expected}, computed {actual}")]
    IntegrityMismatch { expected: String, actual: String },

    #[error("validation error: {0}")]
    Validation(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("database error: {0}")]
    Database(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, TinctureError>;
