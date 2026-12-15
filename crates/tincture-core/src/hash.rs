use crate::error::Result;
use std::io::{self, SeekFrom};
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWrite};

/// Size of each contiguous window sampled by `quick_blake3` on files larger than 192 KiB.
pub const QUICK_BLAKE3_WINDOW_BYTES: usize = 64 * 1024;
/// Maximum file size hashed in full by `quick_blake3` (`3 * 64 KiB = 192 KiB`).
pub const QUICK_BLAKE3_FULL_LIMIT_BYTES: usize = 192 * 1024;

/// Async streaming `TeeWriter` that writes bytes to an underlying `AsyncWrite` target
/// while computing an inline `BLAKE3` cryptographic digest in a single pass and
/// optionally enforcing a strict byte ceiling (for space hard quotas).
pub struct Blake3TeeWriter<W> {
    inner: W,
    hasher: blake3::Hasher,
    bytes_written: u64,
    max_bytes: Option<u64>,
}

impl<W> Blake3TeeWriter<W> {
    pub fn new(inner: W, max_bytes: Option<u64>) -> Self {
        Self {
            inner,
            hasher: blake3::Hasher::new(),
            bytes_written: 0,
            max_bytes,
        }
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    pub fn current_hash_hex(&self) -> String {
        self.hasher.finalize().to_hex().to_string()
    }

    pub fn into_parts(self) -> (W, String, u64) {
        let digest = self.hasher.finalize().to_hex().to_string();
        (self.inner, digest, self.bytes_written)
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Blake3TeeWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(limit) = self.max_bytes {
            if self.bytes_written.saturating_add(buf.len() as u64) > limit {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    format!(
                        "space hard quota limit ({limit} bytes) exceeded during streaming ingest"
                    ),
                )));
            }
        }

        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    self.hasher.update(&buf[..n]);
                    self.bytes_written += n as u64;
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Computes the BLAKE3 hex digest of an in-memory byte slice.
pub fn hash_bytes_blake3(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Computes the `(blake3_hex, size_bytes)` of an existing file asynchronously.
pub async fn hash_file_blake3(path: &Path) -> Result<(String, u64)> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = blake3::Hasher::new();
    let mut total: u64 = 0;
    let mut buf = vec![0u8; 256 * 1024];

    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }

    Ok((hasher.finalize().to_hex().to_string(), total))
}

/// Computes the `192 KiB` `quick_blake3` hex digest of an in-memory byte slice.
///
/// Prefixes `blake3::Hasher` with `file_size.to_le_bytes()`, then hashes:
/// - the entire byte slice when `file_size <= 192 * 1024`, or
/// - three contiguous `64 KiB` windows (head at `0`, mid at `(file_size / 2).saturating_sub(32 * 1024)`,
///   tail at `file_size - 64 * 1024`) when `file_size > 192 * 1024`.
pub fn quick_blake3_bytes(bytes: &[u8]) -> String {
    let file_size = bytes.len() as u64;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&file_size.to_le_bytes());

    if bytes.len() <= QUICK_BLAKE3_FULL_LIMIT_BYTES {
        hasher.update(bytes);
    } else {
        let w = QUICK_BLAKE3_WINDOW_BYTES;
        let mid_start = (bytes.len() / 2).saturating_sub(32 * 1024);
        let tail_start = bytes.len() - w;
        hasher.update(&bytes[..w]);
        hasher.update(&bytes[mid_start..mid_start + w]);
        hasher.update(&bytes[tail_start..tail_start + w]);
    }

    hasher.finalize().to_hex().to_string()
}

/// Computes `(quick_blake3_hex, size_bytes)` for an existing file asynchronously.
///
/// Reads at most `192 KiB` for files larger than `192 KiB` (three `64 KiB` seeks at head/mid/tail).
pub async fn hash_file_quick_blake3(path: &Path) -> Result<(String, u64)> {
    let mut file = tokio::fs::File::open(path).await?;
    let file_size = file.metadata().await?.len();

    if file_size <= QUICK_BLAKE3_FULL_LIMIT_BYTES as u64 {
        let mut buf = Vec::with_capacity(file_size as usize);
        file.read_to_end(&mut buf).await?;
        let actual_len = buf.len() as u64;
        return Ok((quick_blake3_bytes(&buf), actual_len));
    }

    let mut hasher = blake3::Hasher::new();
    hasher.update(&file_size.to_le_bytes());

    let w = QUICK_BLAKE3_WINDOW_BYTES as u64;
    let mid_offset = (file_size / 2).saturating_sub(32 * 1024);
    let tail_offset = file_size - w;

    let mut window = vec![0u8; QUICK_BLAKE3_WINDOW_BYTES];
    for offset in [0u64, mid_offset, tail_offset] {
        file.seek(SeekFrom::Start(offset)).await?;
        file.read_exact(&mut window).await?;
        hasher.update(&window);
    }

    Ok((hasher.finalize().to_hex().to_string(), file_size))
}
