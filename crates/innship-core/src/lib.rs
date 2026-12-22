//! The release format shared by the `innship` CLI and the `innship-update` client: SemVer versions, signed manifests,
//! channel pointers, ML-DSA-65 keys and the encryption private builds use.

pub mod chunks;
pub mod content;
mod index;
mod key;
mod manifest;
mod version;

pub use index::*;
pub use key::{KeyError, PublicKey, SIGNATURE_LEN, SecretKey};
pub use manifest::*;
pub use version::Version;

use std::io::{self, Write};

use sha2::{Digest, Sha256};

/// The lowercase hex SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Passes writes through to `inner` while counting and hashing them.
pub struct Hashing<W: Write> {
    inner: W,
    hash: Sha256,
    size: u64,
}

impl<W: Write> Hashing<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            hash: Sha256::new(),
            size: 0,
        }
    }

    /// The lowercase hex SHA-256 and size of everything written, and the writer.
    pub fn finish(self) -> (String, u64, W) {
        (hex(&self.hash.finalize()), self.size, self.inner)
    }
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(data)?;
        self.hash.update(&data[..written]);
        self.size += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
