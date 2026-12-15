//! Self-contained MIT `TINCENC1` / `TINCENC2` / `TINCENC3` zero-knowledge envelope
//! encryption, verification, and streaming primitives for Tincture and `tincture-recover`.

use crate::error::{Result, TinctureError};
use ring::digest::{Context as Sha256Context, SHA256};
use ring::pbkdf2::{derive as pbkdf2_derive, PBKDF2_HMAC_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, SeekFrom};
use zeroize::Zeroizing;

pub const TINCENC1_MAGIC: &[u8; 8] = b"TINCENC1";
pub const TINCENC2_MAGIC: &[u8; 8] = b"TINCENC2";
pub const TINCENC3_MAGIC: &[u8; 8] = b"TINCENC3";

pub const TINCENC2_DEFAULT_ITERATIONS: u32 = 100_000;
pub const TINCENC2_MAX_ITERATIONS: u32 = 10_000_000;

pub const TINCENC3_HEADER_LEN: usize = 56;
pub const TINCENC3_DEFAULT_SEGMENT_PLAIN_SIZE: u32 = 5 * 1024 * 1024;
pub const TINCENC3_DEFAULT_MULTIPART_THRESHOLD_BYTES: u64 = 5 * 1024 * 1024;
pub const TINCENC3_MAX_SEGMENT_PLAIN_SIZE: u32 = 128 * 1024 * 1024;
pub const TINCENC3_SEG_MAC_DOMAIN: &[u8] = b"TINCENC3_SEG";

pub const TINCENC_SALT_LEN: usize = 16;
pub const TINCENC_NONCE_LEN: usize = 16;
pub const TINCENC_MAC_LEN: usize = 32;
pub const TINCENC1_HEADER_LEN: usize = 8 + TINCENC_NONCE_LEN;
pub const TINCENC1_OVERHEAD: usize = TINCENC1_HEADER_LEN + TINCENC_MAC_LEN;
pub const TINCENC2_HEADER_LEN: usize = 8 + 4 + TINCENC_SALT_LEN + TINCENC_NONCE_LEN;
pub const TINCENC2_OVERHEAD: usize = TINCENC2_HEADER_LEN + TINCENC_MAC_LEN;

const CHUNK_SIZE: usize = 256 * 1024;

const ENC_DERIVE_CONTEXT_V1: &str = "tincture.aipothery.offsite.enc.v1";
const MAC_DERIVE_CONTEXT_V1: &str = "tincture.aipothery.offsite.mac.v1";
const ENC_DERIVE_CONTEXT_V2: &str = "tincture.aipothery.offsite.enc.v2";
const MAC_DERIVE_CONTEXT_V2: &str = "tincture.aipothery.offsite.mac.v2";
const ENC_DERIVE_CONTEXT_V3: &str = "tincture.aipothery.offsite.enc.v3";
const MAC_DERIVE_CONTEXT_V3: &str = "tincture.aipothery.offsite.mac.v3";
const FINGERPRINT_DERIVE_CONTEXT: &str = "tincture.aipothery.offsite.fingerprint.v1";

/// Generates 16 cryptographically random bytes using `ring::rand::SystemRandom`.
pub fn random_bytes_16() -> Result<[u8; 16]> {
    let rng = SystemRandom::new();
    let mut out = [0u8; 16];
    rng.fill(&mut out).map_err(|_| {
        TinctureError::Io(std::io::Error::other(
            "OS CSPRNG failure generating TINCENC salt/nonce",
        ))
    })?;
    Ok(out)
}

/// Generates 32 cryptographically random bytes wrapped in `Zeroizing` using `ring::rand::SystemRandom`.
pub fn random_bytes_32() -> Result<Zeroizing<[u8; 32]>> {
    let rng = SystemRandom::new();
    let mut out = Zeroizing::new([0u8; 32]);
    rng.fill(&mut *out).map_err(|_| {
        TinctureError::Io(std::io::Error::other(
            "OS CSPRNG failure generating random entropy",
        ))
    })?;
    Ok(out)
}

/// Computes lowercase hex SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = ring::digest::digest(&SHA256, data);
    hex::encode(digest.as_ref())
}

fn derive_v1_enc_xof(passphrase: &str, nonce: &[u8; TINCENC_NONCE_LEN]) -> blake3::OutputReader {
    let mut hasher = blake3::Hasher::new_derive_key(ENC_DERIVE_CONTEXT_V1);
    hasher.update(passphrase.as_bytes());
    hasher.update(nonce);
    hasher.finalize_xof()
}

fn derive_v1_mac_key(passphrase: &str, nonce: &[u8; TINCENC_NONCE_LEN]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(MAC_DERIVE_CONTEXT_V1);
    hasher.update(passphrase.as_bytes());
    hasher.update(nonce);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn derive_v2_enc_xof(
    master_key: &[u8; 32],
    nonce: &[u8; TINCENC_NONCE_LEN],
) -> blake3::OutputReader {
    let mut hasher = blake3::Hasher::new_derive_key(ENC_DERIVE_CONTEXT_V2);
    hasher.update(master_key);
    hasher.update(nonce);
    hasher.finalize_xof()
}

fn derive_v2_mac_key(
    master_key: &[u8; 32],
    nonce: &[u8; TINCENC_NONCE_LEN],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(MAC_DERIVE_CONTEXT_V2);
    hasher.update(master_key);
    hasher.update(nonce);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn derive_v3_segment_enc_xof(
    master_key: &[u8; 32],
    base_nonce: &[u8; TINCENC_NONCE_LEN],
    segment_index: u64,
) -> blake3::OutputReader {
    let mut hasher = blake3::Hasher::new_derive_key(ENC_DERIVE_CONTEXT_V3);
    hasher.update(master_key);
    hasher.update(base_nonce);
    hasher.update(&segment_index.to_be_bytes());
    hasher.finalize_xof()
}

fn derive_v3_segment_mac_key(
    master_key: &[u8; 32],
    base_nonce: &[u8; TINCENC_NONCE_LEN],
    segment_index: u64,
) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(MAC_DERIVE_CONTEXT_V3);
    hasher.update(master_key);
    hasher.update(base_nonce);
    hasher.update(&segment_index.to_be_bytes());
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn xor_with_xof(data: &mut [u8], xof: &mut blake3::OutputReader, keystream: &mut [u8]) {
    let len = data.len();
    xof.fill(&mut keystream[..len]);
    for (b, k) in data.iter_mut().zip(&keystream[..len]) {
        *b ^= *k;
    }
}

/// Parsed 56-byte `TINCENC3` segmented authenticated envelope header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tincenc3Header {
    pub pbkdf2_iterations: u32,
    pub segment_plain_size: u32,
    pub total_plain_size: u64,
    pub salt: [u8; TINCENC_SALT_LEN],
    pub base_nonce: [u8; TINCENC_NONCE_LEN],
    pub raw: [u8; TINCENC3_HEADER_LEN],
}

impl Tincenc3Header {
    pub fn new(
        pbkdf2_iterations: u32,
        segment_plain_size: u32,
        total_plain_size: u64,
        salt: [u8; TINCENC_SALT_LEN],
        base_nonce: [u8; TINCENC_NONCE_LEN],
    ) -> Result<Self> {
        if pbkdf2_iterations == 0 || pbkdf2_iterations > TINCENC2_MAX_ITERATIONS {
            return Err(TinctureError::Validation(format!(
                "invalid PBKDF2 iteration count: {pbkdf2_iterations} (must be 1..={TINCENC2_MAX_ITERATIONS})"
            )));
        }
        if segment_plain_size == 0 || segment_plain_size > TINCENC3_MAX_SEGMENT_PLAIN_SIZE {
            return Err(TinctureError::Validation(format!(
                "invalid TINCENC3 segment_plain_size: {segment_plain_size} (must be 1..={TINCENC3_MAX_SEGMENT_PLAIN_SIZE})"
            )));
        }
        let mut raw = [0u8; TINCENC3_HEADER_LEN];
        raw[..8].copy_from_slice(TINCENC3_MAGIC);
        raw[8..12].copy_from_slice(&pbkdf2_iterations.to_be_bytes());
        raw[12..16].copy_from_slice(&segment_plain_size.to_be_bytes());
        raw[16..24].copy_from_slice(&total_plain_size.to_be_bytes());
        raw[24..40].copy_from_slice(&salt);
        raw[40..56].copy_from_slice(&base_nonce);
        Ok(Self {
            pbkdf2_iterations,
            segment_plain_size,
            total_plain_size,
            salt,
            base_nonce,
            raw,
        })
    }

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != TINCENC3_HEADER_LEN {
            return Err(TinctureError::Validation(format!(
                "invalid TINCENC3 header length: {} bytes (expected {TINCENC3_HEADER_LEN})",
                bytes.len()
            )));
        }
        if &bytes[..8] != TINCENC3_MAGIC {
            return Err(TinctureError::Validation(
                "invalid TINCENC3 header magic".to_string(),
            ));
        }
        let pbkdf2_iterations = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let segment_plain_size = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let total_plain_size = u64::from_be_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let mut salt = [0u8; TINCENC_SALT_LEN];
        salt.copy_from_slice(&bytes[24..40]);
        let mut base_nonce = [0u8; TINCENC_NONCE_LEN];
        base_nonce.copy_from_slice(&bytes[40..56]);
        Self::new(
            pbkdf2_iterations,
            segment_plain_size,
            total_plain_size,
            salt,
            base_nonce,
        )
    }

    pub fn total_segments(&self) -> u64 {
        if self.total_plain_size == 0 {
            1
        } else {
            self.total_plain_size
                .div_ceil(u64::from(self.segment_plain_size))
        }
    }

    pub fn expected_total_encrypted_len(&self) -> Result<u64> {
        let mac_overhead = self
            .total_segments()
            .checked_mul(TINCENC_MAC_LEN as u64)
            .ok_or_else(|| TinctureError::Validation("TINCENC3 segment count overflow".into()))?;
        (TINCENC3_HEADER_LEN as u64)
            .checked_add(self.total_plain_size)
            .and_then(|v| v.checked_add(mac_overhead))
            .ok_or_else(|| TinctureError::Validation("TINCENC3 encrypted size overflow".into()))
    }

    /// Returns `(plain_offset, plain_len, is_final, enc_start, enc_end_inclusive)`.
    pub fn segment_bounds(&self, segment_index: u64) -> Result<(u64, usize, bool, u64, u64)> {
        let total_segments = self.total_segments();
        if segment_index >= total_segments {
            return Err(TinctureError::Validation(format!(
                "TINCENC3 segment index {segment_index} out of bounds (total {total_segments})"
            )));
        }
        let seg_cap = u64::from(self.segment_plain_size);
        let plain_offset = segment_index
            .checked_mul(seg_cap)
            .ok_or_else(|| TinctureError::Validation("TINCENC3 plain_offset overflow".into()))?;
        let plain_len = if self.total_plain_size == 0 {
            0
        } else {
            self.total_plain_size
                .checked_sub(plain_offset)
                .ok_or_else(|| {
                    TinctureError::Validation(
                        "TINCENC3 plain_offset exceeds total_plain_size".into(),
                    )
                })?
                .min(seg_cap) as usize
        };
        let is_final = segment_index + 1 == total_segments;
        let seg_slot = seg_cap
            .checked_add(TINCENC_MAC_LEN as u64)
            .ok_or_else(|| TinctureError::Validation("TINCENC3 segment slot overflow".into()))?;
        let seg_byte_offset = segment_index
            .checked_mul(seg_slot)
            .ok_or_else(|| TinctureError::Validation("TINCENC3 enc_start overflow".into()))?;
        let enc_start = (TINCENC3_HEADER_LEN as u64)
            .checked_add(seg_byte_offset)
            .ok_or_else(|| TinctureError::Validation("TINCENC3 enc_start overflow".into()))?;
        let enc_len = (plain_len as u64)
            .checked_add(TINCENC_MAC_LEN as u64)
            .ok_or_else(|| TinctureError::Validation("TINCENC3 enc_len overflow".into()))?;
        let enc_end_inclusive = enc_start
            .checked_add(enc_len)
            .and_then(|v| v.checked_sub(1))
            .ok_or_else(|| {
                TinctureError::Validation("TINCENC3 enc_end_inclusive overflow".into())
            })?;
        Ok((
            plain_offset,
            plain_len,
            is_final,
            enc_start,
            enc_end_inclusive,
        ))
    }
}

/// Derives a 32-byte master key using standard RFC 8018 PBKDF2-HMAC-SHA256.
pub fn pbkdf2_hmac_sha256(passphrase: &[u8], salt: &[u8], iterations: u32) -> Result<[u8; 32]> {
    if iterations == 0 || iterations > TINCENC2_MAX_ITERATIONS {
        return Err(TinctureError::Validation(format!(
            "invalid PBKDF2 iteration count: {iterations} (must be 1..={TINCENC2_MAX_ITERATIONS})"
        )));
    }
    let iter_nz = NonZeroU32::new(iterations).ok_or_else(|| {
        TinctureError::Validation("PBKDF2 iteration count must be non-zero".to_string())
    })?;
    let mut out = [0u8; 32];
    pbkdf2_derive(PBKDF2_HMAC_SHA256, iter_nz, salt, passphrase, &mut out);
    Ok(out)
}

/// Offloads PBKDF2-HMAC-SHA256 master key derivation to Tokio's blocking pool.
pub async fn derive_v2_master_key_async(
    passphrase: &str,
    salt: [u8; TINCENC_SALT_LEN],
    iterations: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    let pass_bytes = Zeroizing::new(passphrase.as_bytes().to_vec());
    let key = tokio::task::spawn_blocking(move || pbkdf2_hmac_sha256(&pass_bytes, &salt, iterations))
        .await
        .map_err(|e| TinctureError::Io(std::io::Error::other(format!("PBKDF2 join error: {e}"))))??;
    Ok(Zeroizing::new(key))
}

/// Computes a stable deterministic key fingerprint for a user passphrase without storing
/// the passphrase itself in SQLite.
pub fn passphrase_fingerprint(passphrase: &str) -> String {
    let mut hasher = blake3::Hasher::new_derive_key(FINGERPRINT_DERIVE_CONTEXT);
    hasher.update(passphrase.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Encrypts `plaintext` into a legacy `TINCENC1` authenticated envelope:
/// `magic (8B) || nonce (16B) || ciphertext (N B) || mac_tag (32B)`.
pub fn encrypt_bytes_tincenc1(plaintext: &[u8], passphrase: &str) -> Vec<u8> {
    let rng = SystemRandom::new();
    let mut nonce = [0u8; TINCENC_NONCE_LEN];
    rng.fill(&mut nonce)
        .expect("OS CSPRNG unavailable for TINCENC1 nonce generation");
    let mut xof = derive_v1_enc_xof(passphrase, &nonce);
    let mac_key = derive_v1_mac_key(passphrase, &nonce);

    let mut ciphertext = plaintext.to_vec();
    let mut keystream = Zeroizing::new(vec![0u8; ciphertext.len()]);
    xor_with_xof(&mut ciphertext, &mut xof, &mut keystream);

    let mut mac = blake3::Hasher::new_keyed(&mac_key);
    mac.update(TINCENC1_MAGIC);
    mac.update(&nonce);
    mac.update(&ciphertext);
    let tag = mac.finalize();

    let mut envelope = Vec::with_capacity(TINCENC1_OVERHEAD + ciphertext.len());
    envelope.extend_from_slice(TINCENC1_MAGIC);
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&ciphertext);
    envelope.extend_from_slice(tag.as_bytes());
    envelope
}

/// Encrypts `plaintext` into a `TINCENC2` salted PBKDF2-HMAC-SHA256 authenticated envelope with
/// explicit `iterations`.
pub fn encrypt_bytes_tincenc2_with_iterations(
    plaintext: &[u8],
    passphrase: &str,
    iterations: u32,
) -> Result<Vec<u8>> {
    if passphrase.is_empty() {
        return Err(TinctureError::Validation(
            "offsite passphrase must not be empty".to_string(),
        ));
    }

    let salt = random_bytes_16()?;
    let nonce = random_bytes_16()?;
    let master_key = Zeroizing::new(pbkdf2_hmac_sha256(
        passphrase.as_bytes(),
        &salt,
        iterations,
    )?);
    let mut xof = derive_v2_enc_xof(&master_key, &nonce);
    let mac_key = derive_v2_mac_key(&master_key, &nonce);

    let mut ciphertext = plaintext.to_vec();
    let mut keystream = Zeroizing::new(vec![0u8; ciphertext.len()]);
    xor_with_xof(&mut ciphertext, &mut xof, &mut keystream);

    let iter_be = iterations.to_be_bytes();
    let mut mac = blake3::Hasher::new_keyed(&mac_key);
    mac.update(TINCENC2_MAGIC);
    mac.update(&iter_be);
    mac.update(&salt);
    mac.update(&nonce);
    mac.update(&ciphertext);
    let tag = mac.finalize();

    let mut envelope = Vec::with_capacity(TINCENC2_OVERHEAD + ciphertext.len());
    envelope.extend_from_slice(TINCENC2_MAGIC);
    envelope.extend_from_slice(&iter_be);
    envelope.extend_from_slice(&salt);
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&ciphertext);
    envelope.extend_from_slice(tag.as_bytes());
    Ok(envelope)
}

/// Encrypts `plaintext` into a `TINCENC2` envelope using `100_000` PBKDF2-HMAC-SHA256 iterations.
pub fn encrypt_bytes_tincenc2(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    encrypt_bytes_tincenc2_with_iterations(plaintext, passphrase, TINCENC2_DEFAULT_ITERATIONS)
}

/// Encrypts and MAC-seals a single `TINCENC3` segment (`ciphertext || 32B keyed BLAKE3 tag`).
pub fn encrypt_tincenc3_segment(
    header: &Tincenc3Header,
    master_key: &[u8; 32],
    segment_index: u64,
    plaintext: &[u8],
    is_final: bool,
) -> Vec<u8> {
    let mut xof = derive_v3_segment_enc_xof(master_key, &header.base_nonce, segment_index);
    let mac_key = derive_v3_segment_mac_key(master_key, &header.base_nonce, segment_index);

    let mut out = Vec::with_capacity(plaintext.len() + TINCENC_MAC_LEN);
    out.extend_from_slice(plaintext);
    let mut keystream = Zeroizing::new(vec![0u8; CHUNK_SIZE.min(plaintext.len().max(1))]);
    for chunk in out.chunks_mut(CHUNK_SIZE) {
        xor_with_xof(chunk, &mut xof, &mut keystream);
    }

    let mut mac = blake3::Hasher::new_keyed(&mac_key);
    mac.update(TINCENC3_SEG_MAC_DOMAIN);
    mac.update(&header.raw);
    mac.update(&header.total_plain_size.to_be_bytes());
    mac.update(&segment_index.to_be_bytes());
    mac.update(&[u8::from(is_final)]);
    mac.update(&(plaintext.len() as u32).to_be_bytes());
    mac.update(&out);
    let tag = mac.finalize();

    out.extend_from_slice(tag.as_bytes());
    out
}

/// Verifies the keyed BLAKE3 MAC of a single `TINCENC3` segment and decrypts it to plaintext.
pub fn decrypt_tincenc3_segment(
    header: &Tincenc3Header,
    master_key: &[u8; 32],
    segment_index: u64,
    expected_plain_len: usize,
    is_final: bool,
    enc_segment: &[u8],
) -> Result<Vec<u8>> {
    let expected_enc_len = expected_plain_len + TINCENC_MAC_LEN;
    if enc_segment.len() != expected_enc_len {
        return Err(TinctureError::Validation(format!(
            "invalid TINCENC3 segment {segment_index} length: {} bytes (expected {expected_enc_len})",
            enc_segment.len()
        )));
    }
    let ciphertext = &enc_segment[..expected_plain_len];
    let mut expected_tag_bytes = [0u8; TINCENC_MAC_LEN];
    expected_tag_bytes.copy_from_slice(&enc_segment[expected_plain_len..]);
    let expected_tag = blake3::Hash::from(expected_tag_bytes);

    let mac_key = derive_v3_segment_mac_key(master_key, &header.base_nonce, segment_index);
    let mut mac = blake3::Hasher::new_keyed(&mac_key);
    mac.update(TINCENC3_SEG_MAC_DOMAIN);
    mac.update(&header.raw);
    mac.update(&header.total_plain_size.to_be_bytes());
    mac.update(&segment_index.to_be_bytes());
    mac.update(&[u8::from(is_final)]);
    mac.update(&(expected_plain_len as u32).to_be_bytes());
    mac.update(ciphertext);
    let actual_tag = mac.finalize();

    if actual_tag != expected_tag {
        return Err(TinctureError::IntegrityMismatch {
            expected: expected_tag.to_hex().to_string(),
            actual: actual_tag.to_hex().to_string(),
        });
    }

    let mut xof = derive_v3_segment_enc_xof(master_key, &header.base_nonce, segment_index);
    let mut plaintext = ciphertext.to_vec();
    let mut keystream = Zeroizing::new(vec![0u8; CHUNK_SIZE.min(plaintext.len().max(1))]);
    for chunk in plaintext.chunks_mut(CHUNK_SIZE) {
        xor_with_xof(chunk, &mut xof, &mut keystream);
    }
    Ok(plaintext)
}

/// Encrypts `plaintext` into a segmented `TINCENC3` envelope with explicit PBKDF2 `iterations`
/// and `segment_plain_size`.
pub fn encrypt_bytes_tincenc3_with_params(
    plaintext: &[u8],
    passphrase: &str,
    iterations: u32,
    segment_plain_size: u32,
) -> Result<Vec<u8>> {
    if passphrase.is_empty() {
        return Err(TinctureError::Validation(
            "offsite passphrase must not be empty".to_string(),
        ));
    }

    let salt = random_bytes_16()?;
    let base_nonce = random_bytes_16()?;
    let header = Tincenc3Header::new(
        iterations,
        segment_plain_size,
        plaintext.len() as u64,
        salt,
        base_nonce,
    )?;
    let master_key = Zeroizing::new(pbkdf2_hmac_sha256(
        passphrase.as_bytes(),
        &salt,
        iterations,
    )?);
    let total_enc_len = header.expected_total_encrypted_len()? as usize;

    let mut envelope = Vec::with_capacity(total_enc_len);
    envelope.extend_from_slice(&header.raw);

    let total_segments = header.total_segments();
    for seg_idx in 0..total_segments {
        let (plain_offset, plain_len, is_final, _, _) = header.segment_bounds(seg_idx)?;
        let start = plain_offset as usize;
        let slice = &plaintext[start..start + plain_len];
        let enc_seg = encrypt_tincenc3_segment(&header, &master_key, seg_idx, slice, is_final);
        envelope.extend_from_slice(&enc_seg);
    }

    Ok(envelope)
}

/// Encrypts `plaintext` into a segmented `TINCENC3` envelope using default PBKDF2 iterations and
/// `5 MiB` segments.
pub fn encrypt_bytes_tincenc3(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    encrypt_bytes_tincenc3_with_params(
        plaintext,
        passphrase,
        TINCENC2_DEFAULT_ITERATIONS,
        TINCENC3_DEFAULT_SEGMENT_PLAIN_SIZE,
    )
}

fn decrypt_bytes_tincenc1_inner(envelope: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    if envelope.len() < TINCENC1_OVERHEAD {
        return Err(TinctureError::Validation(format!(
            "invalid TINCENC1 envelope length: {} bytes (minimum {TINCENC1_OVERHEAD})",
            envelope.len()
        )));
    }

    let mut nonce = [0u8; TINCENC_NONCE_LEN];
    nonce.copy_from_slice(&envelope[8..TINCENC1_HEADER_LEN]);

    let tag_start = envelope.len() - TINCENC_MAC_LEN;
    let ciphertext = &envelope[TINCENC1_HEADER_LEN..tag_start];
    let mut expected_tag_bytes = [0u8; TINCENC_MAC_LEN];
    expected_tag_bytes.copy_from_slice(&envelope[tag_start..]);
    let expected_tag = blake3::Hash::from(expected_tag_bytes);

    let mac_key = derive_v1_mac_key(passphrase, &nonce);
    let mut mac = blake3::Hasher::new_keyed(&mac_key);
    mac.update(TINCENC1_MAGIC);
    mac.update(&nonce);
    mac.update(ciphertext);
    let actual_tag = mac.finalize();

    if actual_tag != expected_tag {
        return Err(TinctureError::IntegrityMismatch {
            expected: expected_tag.to_hex().to_string(),
            actual: actual_tag.to_hex().to_string(),
        });
    }

    let mut xof = derive_v1_enc_xof(passphrase, &nonce);
    let mut plaintext = ciphertext.to_vec();
    let mut keystream = Zeroizing::new(vec![0u8; plaintext.len()]);
    xor_with_xof(&mut plaintext, &mut xof, &mut keystream);
    Ok(plaintext)
}

fn decrypt_bytes_tincenc2_inner(envelope: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    if envelope.len() < TINCENC2_OVERHEAD {
        return Err(TinctureError::Validation(format!(
            "invalid TINCENC2 envelope length: {} bytes (minimum {TINCENC2_OVERHEAD})",
            envelope.len()
        )));
    }

    let mut iter_bytes = [0u8; 4];
    iter_bytes.copy_from_slice(&envelope[8..12]);
    let iterations = u32::from_be_bytes(iter_bytes);

    let mut salt = [0u8; TINCENC_SALT_LEN];
    salt.copy_from_slice(&envelope[12..28]);

    let mut nonce = [0u8; TINCENC_NONCE_LEN];
    nonce.copy_from_slice(&envelope[28..TINCENC2_HEADER_LEN]);

    let master_key = Zeroizing::new(pbkdf2_hmac_sha256(
        passphrase.as_bytes(),
        &salt,
        iterations,
    )?);

    let tag_start = envelope.len() - TINCENC_MAC_LEN;
    let ciphertext = &envelope[TINCENC2_HEADER_LEN..tag_start];
    let mut expected_tag_bytes = [0u8; TINCENC_MAC_LEN];
    expected_tag_bytes.copy_from_slice(&envelope[tag_start..]);
    let expected_tag = blake3::Hash::from(expected_tag_bytes);

    let mac_key = derive_v2_mac_key(&master_key, &nonce);
    let mut mac = blake3::Hasher::new_keyed(&mac_key);
    mac.update(&envelope[..TINCENC2_HEADER_LEN]);
    mac.update(ciphertext);
    let actual_tag = mac.finalize();

    if actual_tag != expected_tag {
        return Err(TinctureError::IntegrityMismatch {
            expected: expected_tag.to_hex().to_string(),
            actual: actual_tag.to_hex().to_string(),
        });
    }

    let mut xof = derive_v2_enc_xof(&master_key, &nonce);
    let mut plaintext = ciphertext.to_vec();
    let mut keystream = Zeroizing::new(vec![0u8; plaintext.len()]);
    xor_with_xof(&mut plaintext, &mut xof, &mut keystream);
    Ok(plaintext)
}

fn decrypt_bytes_tincenc3_inner(
    envelope: &[u8],
    passphrase: &str,
    mut hasher: Option<&mut blake3::Hasher>,
) -> Result<Vec<u8>> {
    if envelope.len() < TINCENC3_HEADER_LEN {
        return Err(TinctureError::Validation(format!(
            "invalid TINCENC3 envelope length: {} bytes (minimum {TINCENC3_HEADER_LEN})",
            envelope.len()
        )));
    }
    let header = Tincenc3Header::parse(&envelope[..TINCENC3_HEADER_LEN])?;
    let expected_len = header.expected_total_encrypted_len()?;
    if envelope.len() as u64 != expected_len {
        return Err(TinctureError::Validation(format!(
            "invalid TINCENC3 envelope length: {} bytes (expected {expected_len})",
            envelope.len()
        )));
    }

    let master_key = Zeroizing::new(pbkdf2_hmac_sha256(
        passphrase.as_bytes(),
        &header.salt,
        header.pbkdf2_iterations,
    )?);

    let mut plaintext = Vec::with_capacity(header.total_plain_size as usize);
    let total_segments = header.total_segments();
    for seg_idx in 0..total_segments {
        let (_, plain_len, is_final, enc_start, enc_end) = header.segment_bounds(seg_idx)?;
        let seg_slice = &envelope[enc_start as usize..=enc_end as usize];
        let dec_seg = decrypt_tincenc3_segment(
            &header,
            &master_key,
            seg_idx,
            plain_len,
            is_final,
            seg_slice,
        )?;
        if let Some(ref mut h) = hasher {
            h.update(&dec_seg);
        }
        plaintext.extend_from_slice(&dec_seg);
    }

    Ok(plaintext)
}

/// Verifies the MAC and decrypts a `TINCENC3`, `TINCENC2`, or legacy `TINCENC1` byte envelope.
pub fn decrypt_bytes_tincenc(envelope: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    if passphrase.is_empty() {
        return Err(TinctureError::Validation(
            "offsite passphrase must not be empty".to_string(),
        ));
    }
    if envelope.len() < 8 {
        return Err(TinctureError::Validation(format!(
            "invalid TINCENC envelope length: {} bytes",
            envelope.len()
        )));
    }
    if &envelope[..8] == TINCENC3_MAGIC {
        decrypt_bytes_tincenc3_inner(envelope, passphrase, None)
    } else if &envelope[..8] == TINCENC2_MAGIC {
        decrypt_bytes_tincenc2_inner(envelope, passphrase)
    } else if &envelope[..8] == TINCENC1_MAGIC {
        decrypt_bytes_tincenc1_inner(envelope, passphrase)
    } else {
        Err(TinctureError::Validation(
            "invalid TINCENC envelope magic header".to_string(),
        ))
    }
}

/// Verifies the MAC(s), decrypts, and computes/verifies the plaintext `BLAKE3` digest in one pass.
pub fn decrypt_bytes_tincenc_verified(
    envelope: &[u8],
    passphrase: &str,
    expected_plaintext_blake3: Option<&str>,
) -> Result<(Vec<u8>, String)> {
    if passphrase.is_empty() {
        return Err(TinctureError::Validation(
            "offsite passphrase must not be empty".to_string(),
        ));
    }
    if envelope.len() < 8 {
        return Err(TinctureError::Validation(format!(
            "invalid TINCENC envelope length: {} bytes",
            envelope.len()
        )));
    }

    let (plain, digest) = if &envelope[..8] == TINCENC3_MAGIC {
        let mut hasher = blake3::Hasher::new();
        let plain = decrypt_bytes_tincenc3_inner(envelope, passphrase, Some(&mut hasher))?;
        (plain, hasher.finalize().to_hex().to_string())
    } else {
        let plain = decrypt_bytes_tincenc(envelope, passphrase)?;
        let digest = blake3::hash(&plain).to_hex().to_string();
        (plain, digest)
    };

    if let Some(expected) = expected_plaintext_blake3 {
        if digest != expected {
            return Err(TinctureError::IntegrityMismatch {
                expected: expected.to_string(),
                actual: digest,
            });
        }
    }
    Ok((plain, digest))
}

/// Backward-compatible wrapper that verifies the keyed BLAKE3 MAC and decrypts a `TINCENC1`,
/// `TINCENC2`, or `TINCENC3` envelope back to plaintext.
pub fn decrypt_bytes_tincenc1(envelope: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    decrypt_bytes_tincenc(envelope, passphrase)
}

/// Streams `src` through legacy `TINCENC1` authenticated envelope encryption into `dst`, returning
/// total encrypted envelope bytes written.
pub async fn encrypt_file_tincenc1(src: &Path, dst: &Path, passphrase: &str) -> Result<u64> {
    if passphrase.is_empty() {
        return Err(TinctureError::Validation(
            "offsite passphrase must not be empty".to_string(),
        ));
    }
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await?;
        }
    }

    let nonce = random_bytes_16()?;
    let mut xof = derive_v1_enc_xof(passphrase, &nonce);
    let mac_key = derive_v1_mac_key(passphrase, &nonce);
    let mut mac = blake3::Hasher::new_keyed(&mac_key);

    let mut src_file = File::open(src).await?;
    let mut dst_file = File::create(dst).await?;

    dst_file.write_all(TINCENC1_MAGIC).await?;
    dst_file.write_all(&nonce).await?;
    mac.update(TINCENC1_MAGIC);
    mac.update(&nonce);

    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut keystream = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
    let mut cipher_bytes: u64 = 0;

    loop {
        let n = src_file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        xor_with_xof(&mut buf[..n], &mut xof, &mut keystream);
        mac.update(&buf[..n]);
        dst_file.write_all(&buf[..n]).await?;
        cipher_bytes += n as u64;
    }

    let tag = mac.finalize();
    dst_file.write_all(tag.as_bytes()).await?;
    dst_file.flush().await?;
    dst_file.sync_all().await?;

    Ok(TINCENC1_OVERHEAD as u64 + cipher_bytes)
}

/// Streams `src` through `TINCENC2` encryption into `dst`, returning
/// `(total_encrypted_bytes, payload_sha256_hex)` for SigV4 upload headers.
pub async fn encrypt_file_tincenc2_with_sha256(
    src: &Path,
    dst: &Path,
    passphrase: &str,
    iterations: u32,
) -> Result<(u64, String)> {
    if passphrase.is_empty() {
        return Err(TinctureError::Validation(
            "offsite passphrase must not be empty".to_string(),
        ));
    }
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await?;
        }
    }

    let salt = random_bytes_16()?;
    let nonce = random_bytes_16()?;
    let master_key = derive_v2_master_key_async(passphrase, salt, iterations).await?;

    let mut xof = derive_v2_enc_xof(&master_key, &nonce);
    let mac_key = derive_v2_mac_key(&master_key, &nonce);
    let mut mac = blake3::Hasher::new_keyed(&mac_key);
    let mut sha = Sha256Context::new(&SHA256);

    let mut src_file = File::open(src).await?;
    let mut dst_file = File::create(dst).await?;

    let mut header = [0u8; TINCENC2_HEADER_LEN];
    header[..8].copy_from_slice(TINCENC2_MAGIC);
    header[8..12].copy_from_slice(&iterations.to_be_bytes());
    header[12..28].copy_from_slice(&salt);
    header[28..TINCENC2_HEADER_LEN].copy_from_slice(&nonce);

    dst_file.write_all(&header).await?;
    mac.update(&header);
    sha.update(&header);

    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut keystream = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
    let mut cipher_bytes: u64 = 0;

    loop {
        let n = src_file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        xor_with_xof(&mut buf[..n], &mut xof, &mut keystream);
        mac.update(&buf[..n]);
        sha.update(&buf[..n]);
        dst_file.write_all(&buf[..n]).await?;
        cipher_bytes += n as u64;
    }

    let tag = mac.finalize();
    dst_file.write_all(tag.as_bytes()).await?;
    sha.update(tag.as_bytes());

    dst_file.flush().await?;
    dst_file.sync_all().await?;

    let payload_sha256 = hex::encode(sha.finish().as_ref());
    Ok((TINCENC2_OVERHEAD as u64 + cipher_bytes, payload_sha256))
}

/// Streams `src` through `TINCENC2` encryption into `dst` with an explicit PBKDF2 iteration
/// count, returning total encrypted envelope bytes written.
pub async fn encrypt_file_tincenc2_with_iterations(
    src: &Path,
    dst: &Path,
    passphrase: &str,
    iterations: u32,
) -> Result<u64> {
    let (bytes, _) = encrypt_file_tincenc2_with_sha256(src, dst, passphrase, iterations).await?;
    Ok(bytes)
}

/// Streams `src` through `TINCENC2` encryption (`100_000` PBKDF2-HMAC-SHA256 iterations) into
/// `dst`, returning total encrypted envelope bytes written.
pub async fn encrypt_file_tincenc2(src: &Path, dst: &Path, passphrase: &str) -> Result<u64> {
    encrypt_file_tincenc2_with_iterations(src, dst, passphrase, TINCENC2_DEFAULT_ITERATIONS).await
}

/// Streams `src` through segmented `TINCENC3` encryption into `dst` with explicit PBKDF2
/// `iterations` and `segment_plain_size`, returning total encrypted envelope bytes written.
pub async fn encrypt_file_tincenc3_with_params(
    src: &Path,
    dst: &Path,
    passphrase: &str,
    iterations: u32,
    segment_plain_size: u32,
) -> Result<u64> {
    if passphrase.is_empty() {
        return Err(TinctureError::Validation(
            "offsite passphrase must not be empty".to_string(),
        ));
    }
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await?;
        }
    }

    let mut src_file = File::open(src).await?;
    let total_plain_size = src_file.metadata().await?.len();
    let salt = random_bytes_16()?;
    let base_nonce = random_bytes_16()?;
    let header = Tincenc3Header::new(
        iterations,
        segment_plain_size,
        total_plain_size,
        salt,
        base_nonce,
    )?;
    let master_key = derive_v2_master_key_async(passphrase, salt, iterations).await?;

    let mut dst_file = File::create(dst).await?;
    dst_file.write_all(&header.raw).await?;

    let total_segments = header.total_segments();
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut keystream = Zeroizing::new(vec![0u8; CHUNK_SIZE]);

    for seg_idx in 0..total_segments {
        let (_, plain_len, is_final, _, _) = header.segment_bounds(seg_idx)?;
        let mut xof = derive_v3_segment_enc_xof(&master_key, &header.base_nonce, seg_idx);
        let mac_key = derive_v3_segment_mac_key(&master_key, &header.base_nonce, seg_idx);
        let mut mac = blake3::Hasher::new_keyed(&mac_key);
        mac.update(TINCENC3_SEG_MAC_DOMAIN);
        mac.update(&header.raw);
        mac.update(&header.total_plain_size.to_be_bytes());
        mac.update(&seg_idx.to_be_bytes());
        mac.update(&[u8::from(is_final)]);
        mac.update(&(plain_len as u32).to_be_bytes());

        let mut remaining = plain_len;
        while remaining > 0 {
            let to_read = remaining.min(buf.len());
            src_file.read_exact(&mut buf[..to_read]).await?;
            xor_with_xof(&mut buf[..to_read], &mut xof, &mut keystream);
            mac.update(&buf[..to_read]);
            dst_file.write_all(&buf[..to_read]).await?;
            remaining -= to_read;
        }
        let tag = mac.finalize();
        dst_file.write_all(tag.as_bytes()).await?;
    }

    dst_file.flush().await?;
    dst_file.sync_all().await?;
    header.expected_total_encrypted_len()
}

/// Streams `src` through segmented `TINCENC3` encryption (`100_000` PBKDF2 iterations, `5 MiB`
/// segments) into `dst`, returning total encrypted envelope bytes written.
pub async fn encrypt_file_tincenc3(src: &Path, dst: &Path, passphrase: &str) -> Result<u64> {
    encrypt_file_tincenc3_with_params(
        src,
        dst,
        passphrase,
        TINCENC2_DEFAULT_ITERATIONS,
        TINCENC3_DEFAULT_SEGMENT_PLAIN_SIZE,
    )
    .await
}

struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

enum ParsedLegacyEnvelope {
    V1 {
        nonce: [u8; TINCENC_NONCE_LEN],
        ciphertext_len: u64,
    },
    V2 {
        master_key: Zeroizing<[u8; 32]>,
        nonce: [u8; TINCENC_NONCE_LEN],
        ciphertext_len: u64,
    },
}

/// Single-pass verification of `TINCENC1`/`TINCENC2` MAC plus optional inline decryption &
/// plaintext BLAKE3 verification (without writing any plaintext to disk).
async fn verify_legacy_file_single_pass(
    file: &mut File,
    file_len: u64,
    magic: [u8; 8],
    passphrase: &str,
    compute_plain_blake3: bool,
) -> Result<(ParsedLegacyEnvelope, Option<String>)> {
    if &magic == TINCENC2_MAGIC {
        if file_len < TINCENC2_OVERHEAD as u64 {
            return Err(TinctureError::Validation(format!(
                "invalid TINCENC2 file length: {file_len} bytes (minimum {TINCENC2_OVERHEAD})"
            )));
        }
        let mut rest_header = [0u8; TINCENC2_HEADER_LEN - 8];
        file.read_exact(&mut rest_header).await?;

        let iterations = u32::from_be_bytes([
            rest_header[0],
            rest_header[1],
            rest_header[2],
            rest_header[3],
        ]);
        let mut salt = [0u8; TINCENC_SALT_LEN];
        salt.copy_from_slice(&rest_header[4..20]);
        let mut nonce = [0u8; TINCENC_NONCE_LEN];
        nonce.copy_from_slice(&rest_header[20..TINCENC2_HEADER_LEN - 8]);

        let master_key = derive_v2_master_key_async(passphrase, salt, iterations).await?;
        let mac_key = derive_v2_mac_key(&master_key, &nonce);
        let mut mac = blake3::Hasher::new_keyed(&mac_key);
        mac.update(&magic);
        mac.update(&rest_header);

        let mut xof = compute_plain_blake3.then(|| derive_v2_enc_xof(&master_key, &nonce));
        let mut plain_hasher = compute_plain_blake3.then(blake3::Hasher::new);

        let ciphertext_len = file_len - TINCENC2_OVERHEAD as u64;
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut keystream = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
        let mut remaining = ciphertext_len;
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            file.read_exact(&mut buf[..to_read]).await?;
            mac.update(&buf[..to_read]);
            if let (Some(ref mut x), Some(ref mut h)) = (&mut xof, &mut plain_hasher) {
                xor_with_xof(&mut buf[..to_read], x, &mut keystream);
                h.update(&buf[..to_read]);
            }
            remaining -= to_read as u64;
        }

        let mut expected_tag_bytes = [0u8; TINCENC_MAC_LEN];
        file.read_exact(&mut expected_tag_bytes).await?;
        let expected_tag = blake3::Hash::from(expected_tag_bytes);
        let actual_tag = mac.finalize();

        // Check MAC BEFORE exposing or comparing plaintext digest.
        if actual_tag != expected_tag {
            return Err(TinctureError::IntegrityMismatch {
                expected: expected_tag.to_hex().to_string(),
                actual: actual_tag.to_hex().to_string(),
            });
        }

        let plain_digest = plain_hasher.map(|h| h.finalize().to_hex().to_string());
        Ok((
            ParsedLegacyEnvelope::V2 {
                master_key,
                nonce,
                ciphertext_len,
            },
            plain_digest,
        ))
    } else if &magic == TINCENC1_MAGIC {
        if file_len < TINCENC1_OVERHEAD as u64 {
            return Err(TinctureError::Validation(format!(
                "invalid TINCENC1 file length: {file_len} bytes (minimum {TINCENC1_OVERHEAD})"
            )));
        }

        let mut nonce = [0u8; TINCENC_NONCE_LEN];
        file.read_exact(&mut nonce).await?;

        let ciphertext_len = file_len - TINCENC1_OVERHEAD as u64;
        let mac_key = derive_v1_mac_key(passphrase, &nonce);
        let mut mac = blake3::Hasher::new_keyed(&mac_key);
        mac.update(TINCENC1_MAGIC);
        mac.update(&nonce);

        let mut xof = compute_plain_blake3.then(|| derive_v1_enc_xof(passphrase, &nonce));
        let mut plain_hasher = compute_plain_blake3.then(blake3::Hasher::new);

        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut keystream = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
        let mut remaining = ciphertext_len;
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            file.read_exact(&mut buf[..to_read]).await?;
            mac.update(&buf[..to_read]);
            if let (Some(ref mut x), Some(ref mut h)) = (&mut xof, &mut plain_hasher) {
                xor_with_xof(&mut buf[..to_read], x, &mut keystream);
                h.update(&buf[..to_read]);
            }
            remaining -= to_read as u64;
        }

        let mut expected_tag_bytes = [0u8; TINCENC_MAC_LEN];
        file.read_exact(&mut expected_tag_bytes).await?;
        let expected_tag = blake3::Hash::from(expected_tag_bytes);
        let actual_tag = mac.finalize();

        if actual_tag != expected_tag {
            return Err(TinctureError::IntegrityMismatch {
                expected: expected_tag.to_hex().to_string(),
                actual: actual_tag.to_hex().to_string(),
            });
        }

        let plain_digest = plain_hasher.map(|h| h.finalize().to_hex().to_string());
        Ok((
            ParsedLegacyEnvelope::V1 {
                nonce,
                ciphertext_len,
            },
            plain_digest,
        ))
    } else {
        Err(TinctureError::Validation(
            "invalid TINCENC file magic header".to_string(),
        ))
    }
}

async fn read_tincenc3_header_checked(file: &mut File, file_len: u64) -> Result<Tincenc3Header> {
    if file_len < TINCENC3_HEADER_LEN as u64 {
        return Err(TinctureError::Validation(format!(
            "invalid TINCENC3 file length: {file_len} bytes (minimum {TINCENC3_HEADER_LEN})"
        )));
    }
    let mut header_bytes = [0u8; TINCENC3_HEADER_LEN];
    header_bytes[..8].copy_from_slice(TINCENC3_MAGIC);
    file.read_exact(&mut header_bytes[8..]).await?;

    let header = Tincenc3Header::parse(&header_bytes)?;
    let expected_len = header.expected_total_encrypted_len()?;
    if file_len != expected_len {
        return Err(TinctureError::Validation(format!(
            "invalid TINCENC3 file length: {file_len} bytes (expected {expected_len})"
        )));
    }
    Ok(header)
}

/// Single-pass `TINCENC3` verify + optional decrypt + plaintext BLAKE3 computation.
async fn process_tincenc3_file_single_pass(
    src_file: &mut File,
    file_len: u64,
    passphrase: &str,
    dst: Option<&Path>,
    expected_plaintext_blake3: Option<&str>,
) -> Result<(u64, String)> {
    let header = read_tincenc3_header_checked(src_file, file_len).await?;
    let master_key =
        derive_v2_master_key_async(passphrase, header.salt, header.pbkdf2_iterations).await?;
    let total_segments = header.total_segments();

    let mut plain_hasher = blake3::Hasher::new();

    if total_segments == 1 {
        let (_, plain_len, is_final, _, _) = header.segment_bounds(0)?;
        let mut enc_seg = vec![0u8; plain_len + TINCENC_MAC_LEN];
        src_file.read_exact(&mut enc_seg).await?;
        let plain_seg =
            decrypt_tincenc3_segment(&header, &master_key, 0, plain_len, is_final, &enc_seg)?;
        plain_hasher.update(&plain_seg);
        let digest = plain_hasher.finalize().to_hex().to_string();
        if let Some(expected) = expected_plaintext_blake3 {
            if digest != expected {
                return Err(TinctureError::IntegrityMismatch {
                    expected: expected.to_string(),
                    actual: digest,
                });
            }
        }
        if let Some(dst_path) = dst {
            if let Some(parent) = dst_path.parent() {
                if !parent.as_os_str().is_empty() {
                    tokio::fs::create_dir_all(parent).await?;
                }
            }
            let mut dst_file = File::create(dst_path).await?;
            dst_file.write_all(&plain_seg).await?;
            dst_file.flush().await?;
            dst_file.sync_all().await?;
        }
        return Ok((header.total_plain_size, digest));
    }

    let mut staged: Option<(PathBuf, TempFileGuard, File)> = None;
    for seg_idx in 0..total_segments {
        let (_, plain_len, is_final, _, _) = header.segment_bounds(seg_idx)?;
        let mut enc_seg = vec![0u8; plain_len + TINCENC_MAC_LEN];
        src_file.read_exact(&mut enc_seg).await?;
        let plain_seg = decrypt_tincenc3_segment(
            &header,
            &master_key,
            seg_idx,
            plain_len,
            is_final,
            &enc_seg,
        )?;
        plain_hasher.update(&plain_seg);

        if let Some(dst_path) = dst {
            if staged.is_none() {
                if let Some(parent) = dst_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        tokio::fs::create_dir_all(parent).await?;
                    }
                }
                let rand_suffix = hex::encode(random_bytes_16()?);
                let tmp_path = PathBuf::from(format!(
                    "{}.tincenc.tmp.{rand_suffix}",
                    dst_path.to_string_lossy()
                ));
                let guard = TempFileGuard::new(tmp_path.clone());
                let file = File::create(&tmp_path).await?;
                staged = Some((tmp_path, guard, file));
            }
            if let Some((_, _, ref mut f)) = staged {
                f.write_all(&plain_seg).await?;
            }
        }
    }

    let digest = plain_hasher.finalize().to_hex().to_string();
    if let Some(expected) = expected_plaintext_blake3 {
        if digest != expected {
            return Err(TinctureError::IntegrityMismatch {
                expected: expected.to_string(),
                actual: digest,
            });
        }
    }

    if let (Some(dst_path), Some((tmp_path, mut guard, mut f))) = (dst, staged) {
        f.flush().await?;
        f.sync_all().await?;
        drop(f);
        tokio::fs::rename(&tmp_path, dst_path).await?;
        guard.disarm();
    }

    Ok((header.total_plain_size, digest))
}

async fn decrypt_verified_file_inner(
    src: &Path,
    dst: &Path,
    passphrase: &str,
    expected_plaintext_blake3: Option<&str>,
) -> Result<(u64, String)> {
    if passphrase.is_empty() {
        return Err(TinctureError::Validation(
            "offsite passphrase must not be empty".to_string(),
        ));
    }

    let mut src_file = File::open(src).await?;
    let file_len = src_file.metadata().await?.len();
    if file_len < 8 {
        return Err(TinctureError::Validation(format!(
            "invalid TINCENC file length: {file_len} bytes"
        )));
    }
    let mut magic = [0u8; 8];
    src_file.read_exact(&mut magic).await?;

    if &magic == TINCENC3_MAGIC {
        return process_tincenc3_file_single_pass(
            &mut src_file,
            file_len,
            passphrase,
            Some(dst),
            expected_plaintext_blake3,
        )
        .await;
    }

    let (parsed, _) =
        verify_legacy_file_single_pass(&mut src_file, file_len, magic, passphrase, false).await?;

    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await?;
        }
    }

    let use_temp = expected_plaintext_blake3.is_some();
    let (write_path, mut guard) = if use_temp {
        let rand_suffix = hex::encode(random_bytes_16()?);
        let tmp_path = PathBuf::from(format!(
            "{}.tincenc.tmp.{rand_suffix}",
            dst.to_string_lossy()
        ));
        (tmp_path.clone(), Some(TempFileGuard::new(tmp_path)))
    } else {
        (dst.to_path_buf(), None)
    };

    let mut dst_file = File::create(&write_path).await?;
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut keystream = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
    let mut plain_hasher = blake3::Hasher::new();

    let written = match parsed {
        ParsedLegacyEnvelope::V1 {
            nonce,
            ciphertext_len,
        } => {
            src_file
                .seek(SeekFrom::Start(TINCENC1_HEADER_LEN as u64))
                .await?;
            let mut xof = derive_v1_enc_xof(passphrase, &nonce);
            let mut remaining = ciphertext_len;
            while remaining > 0 {
                let to_read = (remaining as usize).min(buf.len());
                src_file.read_exact(&mut buf[..to_read]).await?;
                xor_with_xof(&mut buf[..to_read], &mut xof, &mut keystream);
                plain_hasher.update(&buf[..to_read]);
                dst_file.write_all(&buf[..to_read]).await?;
                remaining -= to_read as u64;
            }
            ciphertext_len
        }
        ParsedLegacyEnvelope::V2 {
            master_key,
            nonce,
            ciphertext_len,
        } => {
            src_file
                .seek(SeekFrom::Start(TINCENC2_HEADER_LEN as u64))
                .await?;
            let mut xof = derive_v2_enc_xof(&master_key, &nonce);
            let mut remaining = ciphertext_len;
            while remaining > 0 {
                let to_read = (remaining as usize).min(buf.len());
                src_file.read_exact(&mut buf[..to_read]).await?;
                xor_with_xof(&mut buf[..to_read], &mut xof, &mut keystream);
                plain_hasher.update(&buf[..to_read]);
                dst_file.write_all(&buf[..to_read]).await?;
                remaining -= to_read as u64;
            }
            ciphertext_len
        }
    };

    dst_file.flush().await?;
    dst_file.sync_all().await?;
    drop(dst_file);

    let digest = plain_hasher.finalize().to_hex().to_string();
    if let Some(expected) = expected_plaintext_blake3 {
        if digest != expected {
            return Err(TinctureError::IntegrityMismatch {
                expected: expected.to_string(),
                actual: digest,
            });
        }
    }

    if let Some(ref mut g) = guard {
        tokio::fs::rename(&write_path, dst).await?;
        g.disarm();
    }

    Ok((written, digest))
}

/// Verifies the MAC(s) of a `TINCENC3`, `TINCENC2`, or legacy `TINCENC1` file and streams decrypted
/// plaintext to `dst`, returning plaintext byte count. Never writes plaintext to `dst` if
/// authentication fails.
pub async fn decrypt_file_tincenc(src: &Path, dst: &Path, passphrase: &str) -> Result<u64> {
    let (written, _) = decrypt_verified_file_inner(src, dst, passphrase, None).await?;
    Ok(written)
}

/// Verifies the MAC(s), decrypts `src` to `dst`, and validates/returns `(plain_bytes, blake3_hex)`
/// in a single pass for `TINCENC3` (or authenticated streaming for `TINCENC1`/`TINCENC2`).
pub async fn decrypt_file_tincenc_verified(
    src: &Path,
    dst: &Path,
    passphrase: &str,
    expected_plaintext_blake3: Option<&str>,
) -> Result<(u64, String)> {
    decrypt_verified_file_inner(src, dst, passphrase, expected_plaintext_blake3).await
}

/// Backward-compatible alias for [`decrypt_file_tincenc`] (supports `TINCENC1`, `TINCENC2`, and
/// `TINCENC3`).
pub async fn decrypt_file_tincenc1(src: &Path, dst: &Path, passphrase: &str) -> Result<u64> {
    decrypt_file_tincenc(src, dst, passphrase).await
}

/// Verifies both the `TINCENC` MAC(s) and (optionally) that the decrypted stream matches
/// `expected_plaintext_blake3` in a single read pass without writing plaintext to disk.
pub async fn verify_tincenc_file_integrity(
    src: &Path,
    passphrase: &str,
    expected_plaintext_blake3: Option<&str>,
) -> Result<u64> {
    if passphrase.is_empty() {
        return Err(TinctureError::Validation(
            "offsite passphrase must not be empty".to_string(),
        ));
    }

    let mut src_file = File::open(src).await?;
    let file_len = src_file.metadata().await?.len();
    if file_len < 8 {
        return Err(TinctureError::Validation(format!(
            "invalid TINCENC file length: {file_len} bytes"
        )));
    }
    let mut magic = [0u8; 8];
    src_file.read_exact(&mut magic).await?;

    if &magic == TINCENC3_MAGIC {
        let (total_plain, _) = process_tincenc3_file_single_pass(
            &mut src_file,
            file_len,
            passphrase,
            None,
            expected_plaintext_blake3,
        )
        .await?;
        return Ok(total_plain);
    }

    let (parsed, plain_digest) = verify_legacy_file_single_pass(
        &mut src_file,
        file_len,
        magic,
        passphrase,
        expected_plaintext_blake3.is_some(),
    )
    .await?;

    if let Some(expected_hash) = expected_plaintext_blake3 {
        let actual_hash = plain_digest.unwrap_or_default();
        if actual_hash != expected_hash {
            return Err(TinctureError::IntegrityMismatch {
                expected: expected_hash.to_string(),
                actual: actual_hash,
            });
        }
    }

    Ok(match parsed {
        ParsedLegacyEnvelope::V1 { ciphertext_len, .. } => ciphertext_len,
        ParsedLegacyEnvelope::V2 { ciphertext_len, .. } => ciphertext_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn tincenc_1_2_3_bytes_roundtrip_csprng_nonces_and_tamper_rejection() {
        let pt = b"Tincture MIT open-core TINCENC1/2/3 payload".repeat(40);
        let expected_hash = crate::hash_bytes_blake3(&pt);
        let pass = "open-core-zero-knowledge-pass";

        let e1_a = encrypt_bytes_tincenc1(&pt, pass);
        let e1_b = encrypt_bytes_tincenc1(&pt, pass);
        assert_ne!(
            &e1_a[8..24],
            &e1_b[8..24],
            "SystemRandom nonces must be distinct"
        );
        assert_eq!(decrypt_bytes_tincenc(&e1_a, pass).unwrap(), pt);

        let e2_a = encrypt_bytes_tincenc2_with_iterations(&pt, pass, 32).unwrap();
        let e2_b = encrypt_bytes_tincenc2_with_iterations(&pt, pass, 32).unwrap();
        assert_ne!(&e2_a[12..28], &e2_b[12..28]);
        assert_ne!(&e2_a[28..44], &e2_b[28..44]);
        let (dec2, hash2) =
            decrypt_bytes_tincenc_verified(&e2_a, pass, Some(&expected_hash)).unwrap();
        assert_eq!(dec2, pt);
        assert_eq!(hash2, expected_hash);

        let e3 = encrypt_bytes_tincenc3_with_params(&pt, pass, 32, 512).unwrap();
        assert!(e3.starts_with(TINCENC3_MAGIC));
        let (dec3, hash3) =
            decrypt_bytes_tincenc_verified(&e3, pass, Some(&expected_hash)).unwrap();
        assert_eq!(dec3, pt);
        assert_eq!(hash3, expected_hash);

        // Wrong expected_plaintext_blake3 rejected
        assert!(matches!(
            decrypt_bytes_tincenc_verified(&e3, pass, Some("0000")),
            Err(TinctureError::IntegrityMismatch { .. })
        ));

        // 1-bit tamper rejected on TINCENC3
        let mut tampered = e3.clone();
        tampered[TINCENC3_HEADER_LEN + 10] ^= 0x01;
        assert!(matches!(
            decrypt_bytes_tincenc(&tampered, pass),
            Err(TinctureError::IntegrityMismatch { .. })
        ));
    }

    #[tokio::test]
    async fn tincenc_file_single_pass_verify_and_decrypt_multi_segment() {
        let tmp = TempDir::new().unwrap();
        let pt: Vec<u8> = (0u32..5000).map(|i| ((i * 29 + 7) % 256) as u8).collect();
        let expected_hash = crate::hash_bytes_blake3(&pt);
        let pass = "single-pass-tincenc-pass";

        let src = tmp.path().join("plain.mov");
        tokio::fs::write(&src, &pt).await.unwrap();

        let enc3 = tmp.path().join("multi.v3.tenc");
        encrypt_file_tincenc3_with_params(&src, &enc3, pass, 32, 1024)
            .await
            .unwrap();

        assert_eq!(
            verify_tincenc_file_integrity(&enc3, pass, Some(&expected_hash))
                .await
                .unwrap(),
            pt.len() as u64
        );

        let bad_dst = tmp.path().join("should_not_exist.mov");
        assert!(matches!(
            decrypt_file_tincenc_verified(&enc3, &bad_dst, pass, Some("bad_digest")).await,
            Err(TinctureError::IntegrityMismatch { .. })
        ));
        assert!(!bad_dst.exists());

        let good_dst = tmp.path().join("restored.mov");
        let (len, actual_hash) =
            decrypt_file_tincenc_verified(&enc3, &good_dst, pass, Some(&expected_hash))
                .await
                .unwrap();
        assert_eq!(len, pt.len() as u64);
        assert_eq!(actual_hash, expected_hash);
        assert_eq!(tokio::fs::read(&good_dst).await.unwrap(), pt);

        // V2 single-pass integrity verify + wrong digest rejection
        let enc2 = tmp.path().join("single.v2.tenc");
        encrypt_file_tincenc2_with_iterations(&src, &enc2, pass, 32)
            .await
            .unwrap();
        assert_eq!(
            verify_tincenc_file_integrity(&enc2, pass, Some(&expected_hash))
                .await
                .unwrap(),
            pt.len() as u64
        );
        assert!(matches!(
            verify_tincenc_file_integrity(&enc2, pass, Some("wrong_blake3")).await,
            Err(TinctureError::IntegrityMismatch { .. })
        ));
    }
}
