use base64::{Engine, engine::general_purpose::STANDARD};
use innship_core::{PublicKey, SecretKey};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vectors {
    seed: String,
    public_key: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    context: String,
    data: String,
    deterministic: String,
    hedged: String,
}

fn b64(text: &str) -> Vec<u8> {
    STANDARD.decode(text).unwrap()
}

#[test]
fn matches_noble_post_quantum() {
    let vectors: Vectors = serde_json::from_str(include_str!("../../../testdata/noble/vectors.json")).unwrap();
    let key = SecretKey::parse(&vectors.seed).unwrap();
    assert_eq!(key.encode(), vectors.seed);
    assert_eq!(key.public().encode(), vectors.public_key);
    let public = PublicKey::parse(&vectors.public_key).unwrap();
    for vector in &vectors.vectors {
        let (context, data) = (vector.context.as_bytes(), b64(&vector.data));
        assert_eq!(key.sign(context, &data), b64(&vector.deterministic));
        assert!(public.verify(context, &data, &b64(&vector.hedged)));
        assert!(!public.verify(b"other/v1\n", &data, &b64(&vector.hedged)));
    }
}
