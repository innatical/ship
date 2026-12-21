use std::io::{self, Write};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use sha2::Sha256;

/// The encryption scheme private builds use.
pub const SCHEME: &str = "innship-stream-v1";
/// Plaintext bytes in every chunk but the last.
pub const CHUNK: usize = 64 * 1024;
/// Bytes the AEAD adds to each chunk.
pub const TAG: usize = 16;
/// Random bytes at the start of every chunk's nonce, one set per file.
pub const NONCE_PREFIX: usize = 19;
/// The start of the HKDF info for content keys.
pub const CONTENT_INFO: &[u8] = b"innship/content/v1\n";

/// Reads a 32-byte secret or key written as base64url without padding.
pub fn decode_key(text: &str) -> Option<[u8; 32]> {
    let text = text.trim().trim_end_matches('=').replace('+', "-").replace('/', "_");
    URL_SAFE_NO_PAD.decode(text).ok()?.try_into().ok()
}

/// Writes 32 bytes as base64url without padding.
pub fn encode_key(key: &[u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(key)
}

/// The content key for a private build: HKDF-SHA256 with `secret` as the input key material, no salt, and
/// `"innship/content/v1\n" || name || "\n" || build` as the info.
pub fn content_key(secret: &[u8; 32], name: &str, build: &str) -> [u8; 32] {
    let info = [CONTENT_INFO, name.as_bytes(), b"\n", build.as_bytes()].concat();
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(None, secret)
        .expand(&info, &mut key)
        .expect("32 bytes is a valid HKDF-SHA256 length");
    key
}

fn nonce(prefix: &[u8; NONCE_PREFIX], counter: u32, last: bool) -> XNonce {
    let mut nonce = [0; 24];
    nonce[..NONCE_PREFIX].copy_from_slice(prefix);
    nonce[NONCE_PREFIX..23].copy_from_slice(&counter.to_be_bytes());
    nonce[23] = last as u8;
    nonce.into()
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Encrypts a stream into `innship-stream-v1` chunks. Call [`Encryptor::finish`] once everything is written.
pub struct Encryptor<W: Write> {
    cipher: XChaCha20Poly1305,
    prefix: [u8; NONCE_PREFIX],
    counter: u32,
    buf: Vec<u8>,
    out: W,
}

impl<W: Write> Encryptor<W> {
    pub fn new(key: &[u8; 32], prefix: [u8; NONCE_PREFIX], out: W) -> Self {
        Self {
            cipher: XChaCha20Poly1305::new(key.into()),
            prefix,
            counter: 0,
            buf: Vec::with_capacity(CHUNK + 1),
            out,
        }
    }

    fn seal(&mut self, len: usize, last: bool) -> io::Result<()> {
        let sealed = self
            .cipher
            .encrypt(&nonce(&self.prefix, self.counter, last), &self.buf[..len])
            .map_err(|_| invalid("couldn't encrypt"))?;
        self.out.write_all(&sealed)?;
        self.buf.drain(..len);
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| invalid("the file is too large to encrypt"))?;
        Ok(())
    }

    /// Seals the last chunk and returns the writer.
    pub fn finish(mut self) -> io::Result<W> {
        self.seal(self.buf.len(), true)?;
        self.out.flush()?;
        Ok(self.out)
    }
}

impl<W: Write> Write for Encryptor<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        while self.buf.len() > CHUNK {
            self.seal(CHUNK, false)?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Decrypts a `innship-stream-v1` stream as it's written. Writes fail with [`io::ErrorKind::InvalidData`] on the
/// first chunk that doesn't authenticate, and [`Decryptor::finish`] fails if the stream was cut short.
pub struct Decryptor<W: Write> {
    cipher: XChaCha20Poly1305,
    prefix: [u8; NONCE_PREFIX],
    counter: u32,
    buf: Vec<u8>,
    out: W,
}

impl<W: Write> Decryptor<W> {
    pub fn new(key: &[u8; 32], prefix: [u8; NONCE_PREFIX], out: W) -> Self {
        Self {
            cipher: XChaCha20Poly1305::new(key.into()),
            prefix,
            counter: 0,
            buf: Vec::with_capacity(CHUNK + TAG + 1),
            out,
        }
    }

    fn open(&mut self, len: usize, last: bool) -> io::Result<()> {
        let payload = Payload {
            msg: &self.buf[..len],
            aad: b"",
        };
        let opened = self
            .cipher
            .decrypt(&nonce(&self.prefix, self.counter, last), payload)
            .map_err(|_| invalid("the private build didn't decrypt: the key is wrong or the file is damaged"))?;
        self.out.write_all(&opened)?;
        self.buf.drain(..len);
        self.counter = self.counter.checked_add(1).ok_or_else(|| invalid("the file is too large"))?;
        Ok(())
    }

    /// Opens the last chunk and returns the writer.
    pub fn finish(mut self) -> io::Result<W> {
        if self.buf.len() < TAG {
            return Err(invalid("the private build is cut short"));
        }
        self.open(self.buf.len(), true)?;
        self.out.flush()?;
        Ok(self.out)
    }
}

impl<W: Write> Write for Decryptor<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        while self.buf.len() > CHUNK + TAG {
            self.open(CHUNK + TAG, false)?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// The ciphertext size of a plaintext of `size` bytes.
pub fn encrypted_size(size: u64) -> u64 {
    let chunks = if size == 0 { 1 } else { size.div_ceil(CHUNK as u64) };
    size + chunks * TAG as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    fn seal(key: &[u8; 32], data: &[u8]) -> Vec<u8> {
        let mut encryptor = Encryptor::new(key, [7; NONCE_PREFIX], Vec::new());
        for piece in data.chunks(1000) {
            encryptor.write_all(piece).unwrap();
        }
        encryptor.finish().unwrap()
    }

    fn open(key: &[u8; 32], data: &[u8]) -> io::Result<Vec<u8>> {
        let mut decryptor = Decryptor::new(key, [7; NONCE_PREFIX], Vec::new());
        for piece in data.chunks(777) {
            decryptor.write_all(piece)?;
        }
        decryptor.finish()
    }

    #[test]
    fn derives_the_documented_key() {
        let secret: [u8; 32] = std::array::from_fn(|i| i as u8);
        assert_eq!(
            hex(&content_key(&secret, "example-app", "AAECAwQFBgcICQoLDA0ODw")),
            "989e9d6ce0cde06874eb61cf4b20e75e17d3acf078eaf3612d2297d5b37d0056"
        );
        assert_ne!(
            content_key(&secret, "example-app", "other"),
            content_key(&secret, "example-app", "AAECAwQFBgcICQoLDA0ODw")
        );
        assert_eq!(decode_key(&encode_key(&secret)), Some(secret));
    }

    #[test]
    fn round_trips_every_size() {
        let key = [1; 32];
        for size in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * CHUNK + 5] {
            let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let sealed = seal(&key, &data);
            assert_eq!(sealed.len() as u64, encrypted_size(size as u64), "{size}");
            assert_eq!(open(&key, &sealed).unwrap(), data, "{size}");
        }
    }

    #[test]
    fn rejects_wrong_keys_and_damage() {
        let key = [1; 32];
        let data = vec![5; 2 * CHUNK + 10];
        let sealed = seal(&key, &data);
        assert!(open(&[2; 32], &sealed).is_err());
        let mut flipped = sealed.clone();
        flipped[CHUNK + 40] ^= 1;
        assert!(open(&key, &flipped).is_err());
        assert!(open(&key, &sealed[..2 * (CHUNK + TAG)]).is_err());
        assert!(open(&key, &sealed[..sealed.len() - 1]).is_err());
        assert!(open(&key, &sealed[..5]).is_err());
        let mut swapped = sealed[CHUNK + TAG..2 * (CHUNK + TAG)].to_vec();
        swapped.extend_from_slice(&sealed[..CHUNK + TAG]);
        swapped.extend_from_slice(&sealed[2 * (CHUNK + TAG)..]);
        assert!(open(&key, &swapped).is_err());
    }
}
