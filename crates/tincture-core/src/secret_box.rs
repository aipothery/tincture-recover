//! Symmetric authenticated encryption (`ENCv1`) at rest for sensitive daemon secrets
//! (e.g., S3/B2/R2 `secret_access_key`) using `ring::aead::AES_256_GCM` and `zeroize`.

use crate::error::{Result, TinctureError};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const ENCRYPTED_SECRET_PREFIX: &str = "ENCv1:";
pub const MASTER_KEY_ENV: &str = "TINCTURE_MASTER_KEY";
pub const MASTER_KEY_FILE_NAME: &str = ".tincture.master.key";

const SECRET_BOX_AAD: &[u8] = b"tincture.secret_box.v1";
const MASTER_KEY_DERIVE_CONTEXT: &str = "tincture.aipothery.secret_box.master_key.v1";

#[derive(Clone)]
enum KeySource {
    Fixed(Arc<Zeroizing<[u8; 32]>>),
    KeyFile {
        path: PathBuf,
        cached: Arc<Mutex<Option<Zeroizing<[u8; 32]>>>>,
    },
}

/// Authenticated AES-256-GCM secret wrapper producing `ENCv1:<nonce_hex>:<ciphertext_and_tag_hex>`.
#[derive(Clone)]
pub struct SecretBox {
    source: KeySource,
}

impl fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.source {
            KeySource::Fixed(_) => f.debug_struct("SecretBox").field("source", &"<redacted>").finish(),
            KeySource::KeyFile { path, .. } => f
                .debug_struct("SecretBox")
                .field("keyfile", path)
                .finish(),
        }
    }
}

fn parse_master_key_str(raw: &str) -> Result<Zeroizing<[u8; 32]>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TinctureError::Validation(
            "master key must not be empty".to_string(),
        ));
    }
    if trimmed.len() == 64 {
        if let Ok(decoded) = hex::decode(trimmed) {
            if decoded.len() == 32 {
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&decoded);
                return Ok(key);
            }
        }
    }
    Ok(Zeroizing::new(blake3::derive_key(
        MASTER_KEY_DERIVE_CONTEXT,
        trimmed.as_bytes(),
    )))
}

fn read_keyfile(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let bytes = Zeroizing::new(std::fs::read(path)?);
    if bytes.len() == 32 {
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&bytes);
        return Ok(key);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        TinctureError::Validation(format!(
            "master keyfile '{}' contains invalid UTF-8",
            path.display()
        ))
    })?;
    let trimmed = text.trim();
    let decoded = Zeroizing::new(hex::decode(trimmed).map_err(|_| {
        TinctureError::Validation(format!(
            "master keyfile '{}' must contain 64 hex chars or 32 raw bytes",
            path.display()
        ))
    })?);
    if decoded.len() != 32 {
        return Err(TinctureError::Validation(format!(
            "master keyfile '{}' decoded to {} bytes (expected 32)",
            path.display(),
            decoded.len()
        )));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&decoded);
    Ok(key)
}

#[cfg(windows)]
fn resolve_current_windows_user_sid() -> Option<String> {
    let output = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        for field in line.split(',') {
            let trimmed = field.trim().trim_matches('"').trim();
            if trimmed.starts_with("S-1-")
                && trimmed.len() > 4
                && trimmed[4..]
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b == b'-')
            {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Best-effort restriction of a sensitive key, credential, or certificate path to the current
/// user (and local `Administrators` `*S-1-5-32-544` + `SYSTEM` `*S-1-5-18` on Windows; `0o600`/`0o700` on Unix).
pub fn harden_secret_path_acl(path: &Path, is_dir: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if is_dir { 0o700 } else { 0o600 };
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(windows)]
    {
        let Some(sid) = resolve_current_windows_user_sid() else {
            return;
        };
        let perm = if is_dir { "(OI)(CI)F" } else { "F" };
        let _ = std::process::Command::new("icacls")
            .arg(path)
            .arg("/inheritance:r")
            .arg("/grant:r")
            .arg(format!("*{sid}:{perm}"))
            .arg(format!("*S-1-5-32-544:{perm}"))
            .arg(format!("*S-1-5-18:{perm}"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output();
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, is_dir);
    }
}

fn write_keyfile_0600(path: &Path, key: &[u8; 32]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let hex_key = Zeroizing::new(format!("{}\n", hex::encode(key)));
    let tmp_name = format!("{MASTER_KEY_FILE_NAME}.tmp.{}", Uuid::new_v4().simple());
    let tmp_path = path.with_file_name(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path)?;
    if let Err(err) = (|| -> std::io::Result<()> {
        file.write_all(hex_key.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })() {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(TinctureError::Io(err));
    }
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }

    let link_res = std::fs::hard_link(&tmp_path, path);
    let _ = std::fs::remove_file(&tmp_path);

    match link_res {
        Ok(()) => {
            #[cfg(windows)]
            harden_secret_path_acl(path, false);
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(TinctureError::Io(err)),
    }
}

impl SecretBox {
    /// Creates a `SecretBox` from an explicit 32-byte key.
    pub fn from_key(key: [u8; 32]) -> Self {
        Self {
            source: KeySource::Fixed(Arc::new(Zeroizing::new(key))),
        }
    }

    /// Creates a `SecretBox` from a 64-char hex key or arbitrary passphrase.
    pub fn from_passphrase_or_hex(input: &str) -> Result<Self> {
        let key = parse_master_key_str(input)?;
        Ok(Self {
            source: KeySource::Fixed(Arc::new(key)),
        })
    }

    /// Creates a `SecretBox` backed by an on-disk `0600` keyfile (created lazily on first encrypt).
    pub fn from_keyfile(path: PathBuf) -> Self {
        Self {
            source: KeySource::KeyFile {
                path,
                cached: Arc::new(Mutex::new(None)),
            },
        }
    }

    /// Creates an ephemeral in-memory `SecretBox` (intended for `:memory:` SQLite tests).
    pub fn ephemeral() -> Result<Self> {
        let rng = SystemRandom::new();
        let mut key = Zeroizing::new([0u8; 32]);
        rng.fill(&mut *key).map_err(|_| {
            TinctureError::Database("CSPRNG failure generating ephemeral SecretBox key".to_string())
        })?;
        Ok(Self {
            source: KeySource::Fixed(Arc::new(key)),
        })
    }

    /// Resolves a `SecretBox` from `TINCTURE_MASTER_KEY` or `<db_dir>/.tincture.master.key`
    /// (falling back to an ephemeral key when `db_path` is `:memory:`).
    pub fn for_db_path(db_path: &Path) -> Result<Self> {
        if let Ok(env_val) = std::env::var(MASTER_KEY_ENV) {
            if !env_val.trim().is_empty() {
                return Self::from_passphrase_or_hex(&env_val);
            }
        }

        let path_str = db_path.to_string_lossy();
        if path_str == ":memory:" || path_str.starts_with("file::memory:") {
            return Self::ephemeral();
        }

        let db_dir = db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        Ok(Self::from_keyfile(db_dir.join(MASTER_KEY_FILE_NAME)))
    }

    /// Returns `true` if `value` is formatted as an `ENCv1:...` sealed envelope.
    pub fn is_encrypted(value: &str) -> bool {
        value.starts_with(ENCRYPTED_SECRET_PREFIX)
    }

    fn load_or_create_key(&self, create_if_missing: bool) -> Result<Zeroizing<[u8; 32]>> {
        match &self.source {
            KeySource::Fixed(key) => Ok(Zeroizing::new(***key)),
            KeySource::KeyFile { path, cached } => {
                let mut guard = cached.lock().map_err(|_| {
                    TinctureError::Database("SecretBox key cache mutex poisoned".to_string())
                })?;
                if let Some(ref key) = *guard {
                    return Ok(Zeroizing::new(**key));
                }

                let key = if path.exists() {
                    read_keyfile(path)?
                } else if create_if_missing {
                    let rng = SystemRandom::new();
                    let mut generated = Zeroizing::new([0u8; 32]);
                    rng.fill(&mut *generated).map_err(|_| {
                        TinctureError::Database(
                            "CSPRNG failure generating master keyfile".to_string(),
                        )
                    })?;
                    write_keyfile_0600(path, &generated)?;
                    // Re-read in case of a concurrent create_new race.
                    if path.exists() {
                        read_keyfile(path)?
                    } else {
                        generated
                    }
                } else {
                    return Err(TinctureError::Validation(format!(
                        "master keyfile '{}' does not exist",
                        path.display()
                    )));
                };

                *guard = Some(Zeroizing::new(*key));
                Ok(key)
            }
        }
    }

    /// Encrypts `plaintext` into `ENCv1:<nonce_hex>:<ciphertext_and_tag_hex>`.
    pub fn encrypt(&self, plaintext: &str) -> Result<String> {
        let key_bytes = self.load_or_create_key(true)?;
        let unbound = UnboundKey::new(&AES_256_GCM, &*key_bytes).map_err(|_| {
            TinctureError::Database("failed to initialize AES-256-GCM key".to_string())
        })?;
        let key = LessSafeKey::new(unbound);

        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rng.fill(&mut nonce_bytes).map_err(|_| {
            TinctureError::Database("CSPRNG failure generating AES-GCM nonce".to_string())
        })?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut buf = Zeroizing::new(plaintext.as_bytes().to_vec());
        key.seal_in_place_append_tag(nonce, Aad::from(SECRET_BOX_AAD), &mut *buf)
            .map_err(|_| TinctureError::Database("AES-256-GCM encryption failed".to_string()))?;

        Ok(format!(
            "{ENCRYPTED_SECRET_PREFIX}{}:{}",
            hex::encode(nonce_bytes),
            hex::encode(&*buf)
        ))
    }

    /// Decrypts an `ENCv1:<nonce_hex>:<ciphertext_and_tag_hex>` envelope.
    pub fn decrypt(&self, encoded: &str) -> Result<String> {
        let rest = encoded.strip_prefix(ENCRYPTED_SECRET_PREFIX).ok_or_else(|| {
            TinctureError::Validation("secret does not have ENCv1: prefix".to_string())
        })?;
        let (nonce_hex, ct_hex) = rest.split_once(':').ok_or_else(|| {
            TinctureError::Validation("malformed ENCv1 secret envelope".to_string())
        })?;

        let nonce_vec = hex::decode(nonce_hex)
            .map_err(|_| TinctureError::Validation("invalid ENCv1 nonce hex".to_string()))?;
        let nonce_arr: [u8; NONCE_LEN] = nonce_vec
            .try_into()
            .map_err(|_| TinctureError::Validation("invalid ENCv1 nonce length".to_string()))?;

        let mut ct_buf = Zeroizing::new(hex::decode(ct_hex).map_err(|_| {
            TinctureError::Validation("invalid ENCv1 ciphertext hex".to_string())
        })?);

        let key_bytes = self.load_or_create_key(false)?;
        let unbound = UnboundKey::new(&AES_256_GCM, &*key_bytes).map_err(|_| {
            TinctureError::Database("failed to initialize AES-256-GCM key".to_string())
        })?;
        let key = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key(nonce_arr);

        let plaintext = key
            .open_in_place(nonce, Aad::from(SECRET_BOX_AAD), &mut ct_buf)
            .map_err(|_| {
                TinctureError::Validation(
                    "secret decryption failed: invalid key or tampered ciphertext".to_string(),
                )
            })?;

        let out = std::str::from_utf8(plaintext).map_err(|_| {
            TinctureError::Validation("decrypted secret is not valid UTF-8".to_string())
        })?;
        Ok(out.to_owned())
    }

    /// Decrypts `ENCv1:...` values or returns legacy plaintext along with `was_legacy = true`.
    pub fn decrypt_maybe_legacy(&self, stored: &str) -> Result<(String, bool)> {
        if Self::is_encrypted(stored) {
            Ok((self.decrypt(stored)?, false))
        } else {
            Ok((stored.to_string(), true))
        }
    }

    /// Signs `payload` with a domain-separated HMAC-SHA256 key derived from this `SecretBox`,
    /// returning `<hex_payload>.<hex_tag>`.
    pub fn sign_scoped_token(&self, context: &str, payload: &str) -> Result<String> {
        let master = self.load_or_create_key(true)?;
        let mut derived = Zeroizing::new([0u8; 32]);
        let mut hasher = blake3::Hasher::new_derive_key(context);
        hasher.update(&*master);
        derived.copy_from_slice(hasher.finalize().as_bytes());
        let key = hmac::Key::new(hmac::HMAC_SHA256, &*derived);
        let payload_hex = hex::encode(payload.as_bytes());
        let tag = hmac::sign(&key, payload_hex.as_bytes());
        Ok(format!("{payload_hex}.{}", hex::encode(tag.as_ref())))
    }

    /// Verifies a token created by [`Self::sign_scoped_token`] and returns its decoded payload.
    pub fn verify_scoped_token(&self, context: &str, token: &str) -> Result<String> {
        let (payload_hex, tag_hex) = token.trim().split_once('.').ok_or_else(|| {
            TinctureError::Unauthorized("malformed scoped unlock token".to_string())
        })?;
        let tag_bytes = hex::decode(tag_hex).map_err(|_| {
            TinctureError::Unauthorized("invalid scoped unlock token tag".to_string())
        })?;
        let master = self.load_or_create_key(false)?;
        let mut derived = Zeroizing::new([0u8; 32]);
        let mut hasher = blake3::Hasher::new_derive_key(context);
        hasher.update(&*master);
        derived.copy_from_slice(hasher.finalize().as_bytes());
        let key = hmac::Key::new(hmac::HMAC_SHA256, &*derived);
        hmac::verify(&key, payload_hex.as_bytes(), &tag_bytes).map_err(|_| {
            TinctureError::Unauthorized("invalid or expired share unlock token".to_string())
        })?;
        let payload_bytes = hex::decode(payload_hex).map_err(|_| {
            TinctureError::Unauthorized("invalid scoped unlock token payload".to_string())
        })?;
        String::from_utf8(payload_bytes).map_err(|_| {
            TinctureError::Unauthorized("non-UTF-8 scoped unlock token payload".to_string())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn secret_box_encrypts_decrypts_and_rejects_tamper_or_wrong_key() {
        let sb = SecretBox::from_key([0x42u8; 32]);
        let enc1 = sb.encrypt("super-secret-s3-key").unwrap();
        let enc2 = sb.encrypt("super-secret-s3-key").unwrap();

        assert!(enc1.starts_with(ENCRYPTED_SECRET_PREFIX));
        assert!(enc2.starts_with(ENCRYPTED_SECRET_PREFIX));
        assert_ne!(enc1, enc2, "random nonces must produce distinct ciphertexts");
        assert_eq!(sb.decrypt(&enc1).unwrap(), "super-secret-s3-key");
        assert_eq!(sb.decrypt(&enc2).unwrap(), "super-secret-s3-key");

        // Wrong key fails
        let wrong = SecretBox::from_key([0x99u8; 32]);
        assert!(wrong.decrypt(&enc1).is_err());

        // Tampered ciphertext fails
        let mut tampered = enc1.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == '0' { '1' } else { '0' });
        assert!(sb.decrypt(&tampered).is_err());
    }

    #[test]
    fn secret_box_keyfile_persists_with_0600_and_supports_passphrase_or_hex() {
        let tmp = TempDir::new().unwrap();
        let keyfile = tmp.path().join(MASTER_KEY_FILE_NAME);
        assert!(!keyfile.exists());

        let sb1 = SecretBox::from_keyfile(keyfile.clone());
        let sealed = sb1.encrypt("r2-secret-access-key").unwrap();
        assert!(keyfile.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&keyfile).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Fresh SecretBox instance pointing to same keyfile decrypts cleanly
        let sb2 = SecretBox::from_keyfile(keyfile);
        assert_eq!(sb2.decrypt(&sealed).unwrap(), "r2-secret-access-key");

        // Hex vs passphrase derivation
        let hex_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sb_hex = SecretBox::from_passphrase_or_hex(hex_key).unwrap();
        let sb_pass = SecretBox::from_passphrase_or_hex("studio-master-passphrase").unwrap();
        let sealed_pass = sb_pass.encrypt("b2-app-key").unwrap();
        assert_eq!(sb_pass.decrypt(&sealed_pass).unwrap(), "b2-app-key");
        assert!(sb_hex.decrypt(&sealed_pass).is_err());

        // Ephemeral :memory: SecretBox works
        let mem = SecretBox::for_db_path(Path::new(":memory:")).unwrap();
        let mem_sealed = mem.encrypt("ephemeral-secret").unwrap();
        assert_eq!(mem.decrypt(&mem_sealed).unwrap(), "ephemeral-secret");
    }
}
