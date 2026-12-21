//! The backup key written out for paper: 56 base32 characters in groups of four, the last four a checksum, so a
//! mistyped character is caught when it's read back.

use anyhow::{Result, bail};
use innship_core::{SecretKey, sha256_hex};

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const SEED_CHARS: usize = 52;
const CHECK_CHARS: usize = 4;

pub fn encode(key: &SecretKey) -> String {
    let seed = seed(key);
    let mut chars = base32(&seed);
    chars.extend(checksum(&seed));
    chars
        .chunks(4)
        .map(|group| String::from_utf8_lossy(group).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

/// Reads a sheet back. Case, spaces and dashes don't matter, and 0, 1 and 8 are read as O, I and B.
pub fn decode(text: &str) -> Result<SecretKey> {
    let chars: Vec<u8> = text
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'-')
        .map(|b| match b.to_ascii_uppercase() {
            b'0' => b'O',
            b'1' => b'I',
            b'8' => b'B',
            other => other,
        })
        .collect();
    if chars.len() != SEED_CHARS + CHECK_CHARS {
        bail!(
            "a backup key sheet has {} characters, not {}",
            SEED_CHARS + CHECK_CHARS,
            chars.len()
        );
    }
    let mut bits = 0u32;
    let mut count = 0;
    let mut seed = Vec::with_capacity(32);
    for &c in &chars[..SEED_CHARS] {
        let Some(value) = ALPHABET.iter().position(|a| *a == c) else {
            bail!("{:?} can't be on a backup key sheet", c as char);
        };
        bits = (bits << 5) | value as u32;
        count += 5;
        if count >= 8 {
            count -= 8;
            seed.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    let seed: [u8; 32] = seed
        .try_into()
        .map_err(|_| anyhow::anyhow!("the backup key sheet doesn't hold 32 bytes"))?;
    if checksum(&seed) != chars[SEED_CHARS..] {
        bail!("the backup key sheet's checksum doesn't match, so a character is wrong");
    }
    Ok(SecretKey::from_seed(seed))
}

/// The last group, which someone confirms they wrote down by typing it back.
pub fn last_group(sheet: &str) -> &str {
    sheet.rsplit('-').next().unwrap_or_default()
}

fn seed(key: &SecretKey) -> [u8; 32] {
    let encoded = key.encode();
    let bytes = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, encoded).expect("seeds encode");
    bytes.try_into().expect("seeds are 32 bytes")
}

fn base32(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut bits = 0u32;
    let mut count = 0;
    for &byte in bytes {
        bits = (bits << 8) | byte as u32;
        count += 8;
        while count >= 5 {
            count -= 5;
            out.push(ALPHABET[((bits >> count) & 31) as usize]);
        }
        bits &= (1 << count) - 1;
    }
    if count > 0 {
        out.push(ALPHABET[((bits << (5 - count)) & 31) as usize]);
    }
    out
}

fn checksum(seed: &[u8; 32]) -> Vec<u8> {
    let digest = sha256_hex(&[b"innship backup key\n".as_slice(), seed].concat());
    let value = u32::from_str_radix(&digest[..5], 16).expect("hex");
    (0..CHECK_CHARS)
        .rev()
        .map(|i| ALPHABET[((value >> (i * 5)) & 31) as usize])
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_catches_typos() {
        let key = SecretKey::from_seed([0xA7; 32]);
        let sheet = encode(&key);
        assert_eq!(sheet.len(), 56 + 13);
        assert_eq!(decode(&sheet).unwrap().public(), key.public());
        let relaxed = sheet.to_lowercase().replace('-', " ").replace('o', "0");
        assert_eq!(decode(&relaxed).unwrap().public(), key.public());
        assert_eq!(last_group(&sheet).len(), 4);

        let mut typo = sheet.into_bytes();
        typo[5] = if typo[5] == b'A' { b'B' } else { b'A' };
        assert!(decode(&String::from_utf8(typo).unwrap()).is_err());
        assert!(decode("ABCD").is_err());
    }
}
