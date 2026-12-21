use std::io::Write;

use innship_core::{
    content::{Decryptor, Encryptor, NONCE_PREFIX, content_key},
    hex, sha256_hex,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vectors {
    secret: String,
    name: String,
    build: String,
    key: String,
    prefix: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vector {
    size: usize,
    sealed_size: usize,
    sealed_sha256: String,
    sealed: Option<String>,
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn matches_noble_ciphers() {
    let v: Vectors = serde_json::from_str(include_str!("../../../testdata/private/vectors.json")).unwrap();
    let secret: [u8; 32] = unhex(&v.secret).try_into().unwrap();
    let key = content_key(&secret, &v.name, &v.build);
    assert_eq!(hex(&key), v.key);
    let prefix: [u8; NONCE_PREFIX] = unhex(&v.prefix).try_into().unwrap();
    for vector in &v.vectors {
        let plaintext: Vec<u8> = (0..vector.size).map(|i| (i % 251) as u8).collect();
        let mut encryptor = Encryptor::new(&key, prefix, Vec::new());
        encryptor.write_all(&plaintext).unwrap();
        let sealed = encryptor.finish().unwrap();
        assert_eq!(sealed.len(), vector.sealed_size);
        assert_eq!(sha256_hex(&sealed), vector.sealed_sha256);
        if let Some(expected) = &vector.sealed {
            assert_eq!(hex(&sealed), *expected);
        }
        let mut decryptor = Decryptor::new(&key, prefix, Vec::new());
        decryptor.write_all(&sealed).unwrap();
        assert_eq!(decryptor.finish().unwrap(), plaintext);
    }
}
