use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ml_dsa::{EncodedVerifyingKey, KeyExport, MlDsa65, Seed, Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// Bytes in an ML-DSA-65 signature.
pub const SIGNATURE_LEN: usize = 3309;

/// An ML-DSA-65 signing key, kept as its 32-byte seed.
pub struct SecretKey(SigningKey<MlDsa65>);

/// An ML-DSA-65 verifying key.
#[derive(Clone)]
pub struct PublicKey(VerifyingKey<MlDsa65>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    Secret,
    Public,
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Secret => "the signing key isn't a 32-byte seed in base64url",
            Self::Public => "the public key isn't a base64 ML-DSA-65 verifying key",
        })
    }
}

impl std::error::Error for KeyError {}

impl SecretKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(SigningKey::from_seed(&Seed::from(seed)))
    }

    /// Reads a seed written as base64url without padding. Padding and standard base64 are accepted too.
    pub fn parse(text: &str) -> Result<Self, KeyError> {
        let text = text.trim().trim_end_matches('=').replace('+', "-").replace('/', "_");
        let seed = URL_SAFE_NO_PAD.decode(text).map_err(|_| KeyError::Secret)?;
        let seed: [u8; 32] = seed.try_into().map_err(|_| KeyError::Secret)?;
        Ok(Self::from_seed(seed))
    }

    /// The seed as base64url without padding.
    pub fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0.to_bytes())
    }

    pub fn public(&self) -> PublicKey {
        PublicKey(self.0.as_ref().clone())
    }

    /// Signs `context || data` with the deterministic variant of ML-DSA-65 and an empty FIPS 204 context.
    pub fn sign(&self, context: &[u8], data: &[u8]) -> Vec<u8> {
        let message = [context, data].concat();
        let signature: Signature<MlDsa65> = self.0.sign(&message);
        signature.encode().to_vec()
    }
}

impl PublicKey {
    pub fn parse(text: &str) -> Result<Self, KeyError> {
        let bytes = STANDARD.decode(text.trim()).map_err(|_| KeyError::Public)?;
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(bytes.as_slice()).map_err(|_| KeyError::Public)?;
        Ok(Self(VerifyingKey::decode(&encoded)))
    }

    /// The key as standard base64.
    pub fn encode(&self) -> String {
        STANDARD.encode(self.0.encode())
    }

    /// Whether `signature` is this key's signature over `context || data`.
    pub fn verify(&self, context: &[u8], data: &[u8], signature: &[u8]) -> bool {
        let Ok(signature) = Signature::<MlDsa65>::try_from(signature) else {
            return false;
        };
        let message = [context, data].concat();
        self.0.verify(&message, &signature).is_ok()
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.encode() == other.0.encode()
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretKey(public {})", self.public().encode())
    }
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.encode())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let key = SecretKey::from_seed([7; 32]);
        let public = key.public();
        assert_eq!(SecretKey::parse(&key.encode()).unwrap().public(), public);
        assert_eq!(PublicKey::parse(&public.encode()).unwrap(), public);
        let signature = key.sign(b"ctx\n", b"data");
        assert_eq!(signature.len(), SIGNATURE_LEN);
        assert!(public.verify(b"ctx\n", b"data", &signature));
        assert!(!public.verify(b"other\n", b"data", &signature));
        assert!(!public.verify(b"ctx\n", b"datA", &signature));
        assert!(!public.verify(b"ctx\n", b"data", &signature[1..]));
        assert!(SecretKey::parse("short").is_err());
        assert!(PublicKey::parse("AAAA").is_err());
    }
}
