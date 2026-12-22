//! Content-defined chunking for large files that change a little between releases. A chunked file is stored as its
//! chunks under `chunks/<sha256>`, shared by every release, plus a chunk list under the list's own SHA-256. Clients
//! rebuild it from chunks they already have in older copies and download only the rest.

use std::io::{self, Read};

use sha2::{Digest, Sha256};

use crate::hex;

/// Chunks are never smaller than this, except the last.
pub const MIN: usize = 128 << 10;
/// Chunks average about this size.
pub const AVG: usize = 512 << 10;
/// Chunks are never bigger than this.
pub const MAX: usize = 2 << 20;

const MAGIC: &[u8] = b"innship-chunks 1\n";
const ENTRY: usize = 36;
const SMALL_MASK: u64 = !0 << (64 - 21);
const LARGE_MASK: u64 = !0 << (64 - 17);

const GEAR: [u64; 256] = gear();

const fn gear() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut state: u64 = 0x696e_6e73_6869_7031;
    let mut i = 0;
    while i < 256 {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        table[i] = z ^ (z >> 31);
        i += 1;
    }
    table
}

/// Where the next chunk of `data` ends. `data` holds at least [`MAX`] bytes, or everything that's left.
fn cut(data: &[u8]) -> usize {
    let end = data.len().min(MAX);
    if end <= MIN {
        return end;
    }
    let normal = AVG.min(end);
    let mut hash = 0u64;
    let mut i = MIN;
    while i < normal {
        hash = (hash << 1).wrapping_add(GEAR[data[i] as usize]);
        if hash & SMALL_MASK == 0 {
            return i + 1;
        }
        i += 1;
    }
    while i < end {
        hash = (hash << 1).wrapping_add(GEAR[data[i] as usize]);
        if hash & LARGE_MASK == 0 {
            return i + 1;
        }
        i += 1;
    }
    end
}

/// Splits a stream into chunks. The same bytes always split the same way, so data shared between two files mostly
/// lands in the same chunks even when it has moved.
pub struct Chunker<R: Read> {
    reader: R,
    buf: Vec<u8>,
    start: usize,
    done: bool,
    offset: u64,
}

impl<R: Read> Chunker<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            buf: Vec::with_capacity(2 * MAX),
            start: 0,
            done: false,
            offset: 0,
        }
    }

    /// The next chunk and its offset in the stream, or `None` at the end.
    pub fn next_chunk(&mut self) -> io::Result<Option<(u64, &[u8])>> {
        if self.start >= MAX {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        while !self.done && self.buf.len() - self.start < MAX {
            let have = self.buf.len();
            self.buf.resize(have + MAX, 0);
            let read = loop {
                match self.reader.read(&mut self.buf[have..]) {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    other => break other,
                }
            };
            let read = match read {
                Ok(read) => read,
                Err(error) => {
                    self.buf.truncate(have);
                    return Err(error);
                }
            };
            self.buf.truncate(have + read);
            self.done = read == 0;
        }
        let rest = &self.buf[self.start..];
        if rest.is_empty() {
            return Ok(None);
        }
        let len = cut(rest);
        let offset = self.offset;
        let chunk = &self.buf[self.start..self.start + len];
        self.start += len;
        self.offset += len as u64;
        Ok(Some((offset, chunk)))
    }
}

/// One chunk of a file: its SHA-256 and size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Chunk {
    pub sha256: [u8; 32],
    pub size: u32,
}

impl Chunk {
    pub fn of(data: &[u8]) -> Self {
        Self {
            sha256: Sha256::digest(data).into(),
            size: data.len() as u32,
        }
    }

    pub fn hex(&self) -> String {
        hex(&self.sha256)
    }

    /// Where the chunk is stored under the storage prefix.
    pub fn key(&self) -> String {
        chunk_key(&self.hex())
    }
}

/// Where a chunk or chunk list is stored under the storage prefix, by its lowercase hex SHA-256.
pub fn chunk_key(sha256: &str) -> String {
    format!("chunks/{sha256}")
}

/// A file's chunks in order.
pub fn encode(chunks: &[Chunk]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAGIC.len() + chunks.len() * ENTRY);
    out.extend_from_slice(MAGIC);
    for chunk in chunks {
        out.extend_from_slice(&chunk.sha256);
        out.extend_from_slice(&chunk.size.to_le_bytes());
    }
    out
}

pub fn decode(bytes: &[u8]) -> Result<Vec<Chunk>, String> {
    let body = bytes.strip_prefix(MAGIC).ok_or("the chunk list isn't one this build reads")?;
    if body.len() % ENTRY != 0 {
        return Err("the chunk list is cut short".into());
    }
    body.as_chunks::<ENTRY>()
        .0
        .iter()
        .map(|entry| {
            let size = u32::from_le_bytes(entry[32..].try_into().expect("four bytes"));
            if size == 0 || size as usize > MAX {
                return Err(format!("the chunk list has a chunk of {size} bytes"));
            }
            Ok(Chunk {
                sha256: entry[..32].try_into().expect("32 bytes"),
                size,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }

    fn split(bytes: &[u8]) -> Vec<Chunk> {
        let mut chunker = Chunker::new(bytes);
        let mut chunks = Vec::new();
        let mut at = 0;
        while let Some((offset, chunk)) = chunker.next_chunk().unwrap() {
            assert_eq!(offset, at);
            at += chunk.len() as u64;
            chunks.push(Chunk::of(chunk));
        }
        assert_eq!(at, bytes.len() as u64);
        chunks
    }

    #[test]
    fn splits_within_bounds() {
        let bytes = data(20 << 20, 7);
        let chunks = split(&bytes);
        let (last, rest) = chunks.split_last().unwrap();
        assert!(rest.iter().all(|c| (MIN..=MAX).contains(&(c.size as usize))));
        assert!(last.size as usize <= MAX);
        let average = bytes.len() / chunks.len();
        assert!((AVG / 2..AVG * 2).contains(&average), "{average}");
        assert!(split(&[]).is_empty());
        assert_eq!(split(&[1, 2, 3]).len(), 1);
    }

    #[test]
    fn keeps_chunks_around_an_insertion() {
        let bytes = data(16 << 20, 3);
        let mut changed = bytes[..5 << 20].to_vec();
        changed.extend(data(1000, 9));
        changed.extend_from_slice(&bytes[5 << 20..]);
        let before = split(&bytes);
        let after = split(&changed);
        let new = after.iter().filter(|c| !before.contains(c)).count();
        assert!(new <= 3, "{new} of {} chunks changed", after.len());
    }

    #[test]
    fn round_trips_lists() {
        let chunks = split(&data(3 << 20, 5));
        assert_eq!(decode(&encode(&chunks)).unwrap(), chunks);
        assert!(decode(b"nope").is_err());
        let mut short = encode(&chunks);
        short.pop();
        assert!(decode(&short).is_err());
    }
}
