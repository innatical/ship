//! The backup key in a file, encrypted with a passphrase.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use innship_core::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};

use super::{BackupHolder, FileKeys, Project, prompt};

const PASSPHRASE: &str = "INNSHIP_BACKUP_PASSPHRASE";
const MIN_PASSPHRASE: usize = 12;
const SCHEMA: u32 = 1;
const ARGON2ID: &str = "argon2id";
const COST: Cost = Cost {
    memory_kib: 65536,
    iterations: 3,
    parallelism: 1,
};

pub struct File {
    path: PathBuf,
    name: String,
}

#[derive(Clone, Copy)]
struct Cost {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

#[derive(Serialize, Deserialize)]
struct Sealed {
    schema: u32,
    public_key: String,
    kdf: Kdf,
    nonce: String,
    ciphertext: String,
}

#[derive(Serialize, Deserialize)]
struct Kdf {
    name: String,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    salt: String,
}

impl File {
    pub fn new(keys: &FileKeys, project: &Project) -> Result<Self> {
        let path = match keys.path.as_deref() {
            Some(path) => match path.strip_prefix("~/") {
                Some(rest) => home()?.join(rest),
                None => project.dir.join(path),
            },
            None => home()?.join(".innship").join(format!("{}.backup", project.name)),
        };
        Ok(Self {
            path,
            name: project.name.clone(),
        })
    }
}

impl BackupHolder for File {
    fn store(&self, key: &SecretKey) -> Result<()> {
        let passphrase = match std::env::var(PASSPHRASE) {
            Ok(passphrase) => passphrase,
            Err(_) => {
                let first = prompt::hidden("Passphrase for the backup key file:")?;
                if prompt::hidden("The same passphrase again:")? != first {
                    bail!("the passphrases don't match");
                }
                first
            }
        };
        let sealed = seal(key, &self.name, &passphrase, COST)?;
        write_private(&self.path, &serde_json::to_vec_pretty(&sealed)?)
    }

    fn load(&self) -> Result<SecretKey> {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => bail!(
                "there's no backup key at {}; run `innship backup restore` or `innship init`",
                self.path.display()
            ),
            Err(error) => return Err(error).with_context(|| format!("couldn't read {}", self.path.display())),
        };
        let sealed: Sealed =
            serde_json::from_slice(&bytes).with_context(|| format!("{} isn't an innship backup key file", self.path.display()))?;
        let passphrase = match std::env::var(PASSPHRASE) {
            Ok(passphrase) => passphrase,
            Err(_) => prompt::hidden("Passphrase for the backup key file:")?,
        };
        open(&sealed, &self.name, &passphrase).with_context(|| format!("couldn't read {}", self.path.display()))
    }

    fn describe(&self) -> String {
        format!("a passphrase-encrypted file at {}", self.path.display())
    }
}

fn seal(key: &SecretKey, name: &str, passphrase: &str, cost: Cost) -> Result<Sealed> {
    if passphrase.chars().count() < MIN_PASSPHRASE {
        bail!("the passphrase needs at least {MIN_PASSPHRASE} characters");
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut salt).map_err(|error| anyhow!("couldn't get random bytes: {error}"))?;
    getrandom::fill(&mut nonce).map_err(|error| anyhow!("couldn't get random bytes: {error}"))?;
    let public_key = key.public().encode();
    let cipher = cipher(passphrase, &salt, cost)?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: key.encode().as_bytes(),
                aad: &associated(name, &public_key),
            },
        )
        .map_err(|_| anyhow!("couldn't encrypt the backup key"))?;
    Ok(Sealed {
        schema: SCHEMA,
        public_key,
        kdf: Kdf {
            name: ARGON2ID.into(),
            memory_kib: cost.memory_kib,
            iterations: cost.iterations,
            parallelism: cost.parallelism,
            salt: URL_SAFE_NO_PAD.encode(salt),
        },
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
    })
}

fn open(sealed: &Sealed, name: &str, passphrase: &str) -> Result<SecretKey> {
    if sealed.schema != SCHEMA {
        bail!(
            "the backup key file has schema {}, which this innship can't read; update innship",
            sealed.schema
        );
    }
    if sealed.kdf.name != ARGON2ID {
        bail!(
            "the backup key file uses the {:?} kdf, which this innship can't read",
            sealed.kdf.name
        );
    }
    let corrupt = || anyhow!("the backup key file is damaged");
    let salt = URL_SAFE_NO_PAD.decode(&sealed.kdf.salt).map_err(|_| corrupt())?;
    let nonce: [u8; 24] = URL_SAFE_NO_PAD
        .decode(&sealed.nonce)
        .ok()
        .and_then(|nonce| nonce.try_into().ok())
        .ok_or_else(corrupt)?;
    let ciphertext = URL_SAFE_NO_PAD.decode(&sealed.ciphertext).map_err(|_| corrupt())?;
    let cost = Cost {
        memory_kib: sealed.kdf.memory_kib,
        iterations: sealed.kdf.iterations,
        parallelism: sealed.kdf.parallelism,
    };
    let plaintext = cipher(passphrase, &salt, cost)?
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: &associated(name, &sealed.public_key),
            },
        )
        .map_err(|_| anyhow!("the passphrase is wrong, or the file holds another project's backup key"))?;
    let key = std::str::from_utf8(&plaintext)
        .ok()
        .and_then(|text| SecretKey::parse(text).ok())
        .ok_or_else(corrupt)?;
    let public = PublicKey::parse(&sealed.public_key).map_err(|_| corrupt())?;
    if key.public() != public {
        bail!("the backup key in the file doesn't match its public key, so the file is damaged");
    }
    Ok(key)
}

fn cipher(passphrase: &str, salt: &[u8], cost: Cost) -> Result<XChaCha20Poly1305> {
    let params = argon2::Params::new(cost.memory_kib, cost.iterations, cost.parallelism, Some(32))
        .map_err(|error| anyhow!("the backup key file's argon2 parameters aren't usable: {error}"))?;
    let mut key = [0u8; 32];
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|error| anyhow!("couldn't derive a key from the passphrase: {error}"))?;
    let cipher = XChaCha20Poly1305::new(&key.into());
    key.fill(0);
    Ok(cipher)
}

fn associated(name: &str, public_key: &str) -> Vec<u8> {
    format!("innship backup key\n{name}\n{public_key}").into_bytes()
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if !dir.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir).with_context(|| format!("couldn't create {}", dir.display()))?;
    }
    let file_name = path.file_name().map(|name| name.to_string_lossy()).unwrap_or_default();
    let temp = dir.join(format!(".{file_name}.{}.tmp", std::process::id()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options
        .open(&temp)
        .and_then(|mut file| file.write_all(bytes).and_then(|()| file.sync_all()))
        .and_then(|()| fs::rename(&temp, path));
    if let Err(error) = written {
        fs::remove_file(&temp).ok();
        return Err(error).with_context(|| format!("couldn't write {}", path.display()));
    }
    Ok(())
}

fn home() -> Result<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    match std::env::var_os(var) {
        Some(home) if !home.is_empty() => Ok(PathBuf::from(home)),
        _ => bail!("{var} isn't set, so set path in [keys.file] to where the backup key file goes"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHEAP: Cost = Cost {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    #[test]
    fn round_trips_and_rejects_the_wrong_passphrase() {
        let key = SecretKey::from_seed([0x42; 32]);
        let sealed = seal(&key, "example", "correct horse battery", CHEAP).unwrap();
        assert_eq!(sealed.kdf.memory_kib, 64);
        assert_eq!(URL_SAFE_NO_PAD.decode(&sealed.nonce).unwrap().len(), 24);

        let json = serde_json::to_string(&sealed).unwrap();
        assert!(!json.contains(&key.encode()));
        let sealed: Sealed = serde_json::from_str(&json).unwrap();
        assert_eq!(open(&sealed, "example", "correct horse battery").unwrap().public(), key.public());

        let wrong = open(&sealed, "example", "incorrect horse battery").unwrap_err();
        assert!(wrong.to_string().contains("the passphrase is wrong"));
        assert!(open(&sealed, "other", "correct horse battery").is_err());
    }

    #[test]
    fn rejects_short_passphrases_and_swapped_public_keys() {
        let key = SecretKey::from_seed([1; 32]);
        assert!(seal(&key, "example", "short", CHEAP).is_err());

        let mut sealed = seal(&key, "example", "a long enough passphrase", CHEAP).unwrap();
        sealed.public_key = SecretKey::from_seed([2; 32]).public().encode();
        assert!(open(&sealed, "example", "a long enough passphrase").is_err());
    }

    #[test]
    fn writes_privately_and_resolves_paths() {
        let dir = std::env::temp_dir().join(format!("innship-file-test-{}", std::process::id()));
        let path = dir.join("nested").join("example.backup");
        write_private(&path, b"one").unwrap();
        write_private(&path, b"two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
        }
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);

        let project = Project {
            name: "example".into(),
            bucket: None,
            prefix: String::new(),
            dir: dir.clone(),
        };
        let file = File::new(
            &FileKeys {
                path: Some("keys/backup.json".into()),
            },
            &project,
        )
        .unwrap();
        assert_eq!(file.path, dir.join("keys/backup.json"));
        fs::remove_dir_all(&dir).ok();
    }
}
