//! The backup key in the system keychain: the macOS Keychain, Windows Credential Manager, or the Secret Service on
//! Linux.

use anyhow::{Context, Result, bail};
use innship_core::SecretKey;

use super::{BackupHolder, Project};

const SERVICE: &str = "innship";

#[cfg(target_os = "macos")]
const NAME: &str = "the macOS Keychain";
#[cfg(target_os = "windows")]
const NAME: &str = "the Windows Credential Manager";
#[cfg(target_os = "linux")]
const NAME: &str = "the Secret Service";
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
const NAME: &str = "the system keychain";

#[cfg(target_os = "linux")]
const HINT: &str =
    "; it needs an unlocked keyring such as GNOME Keyring or KWallet, so on a server set backup = \"file\" or \"1password\" in [keys]";
#[cfg(not(target_os = "linux"))]
const HINT: &str = "";
const MISSING: &str = "run `innship backup restore` or `innship init`";

pub struct Keychain {
    account: String,
    label: String,
}

impl Keychain {
    pub fn new(project: &Project) -> Self {
        Self {
            account: format!("{} backup key", project.name),
            label: format!("innship {} backup key", project.name),
        }
    }

    fn parse(&self, text: &str) -> Result<SecretKey> {
        SecretKey::parse(text).with_context(|| format!("the entry {:?} in {NAME} doesn't hold a backup key", self.account))
    }
}

impl BackupHolder for Keychain {
    fn store(&self, key: &SecretKey) -> Result<()> {
        native::store(self, &key.encode())
    }

    fn load(&self) -> Result<SecretKey> {
        match native::load(self)? {
            Some(text) => self.parse(&text),
            None => bail!("{NAME} has no {:?}; {MISSING}", self.account),
        }
    }

    fn describe(&self) -> String {
        NAME.into()
    }
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
mod native {
    use std::{collections::HashMap, sync::Arc};

    use anyhow::{Result, anyhow};
    use keyring_core::{CredentialStore, Entry, Error};

    use super::{Keychain, SERVICE};

    pub fn store(keychain: &Keychain, secret: &str) -> Result<()> {
        entry(keychain)?
            .set_password(secret)
            .map_err(|error| anyhow!("couldn't store the backup key in {}: {error}{}", super::NAME, super::HINT))
    }

    pub fn load(keychain: &Keychain) -> Result<Option<String>> {
        match entry(keychain)?.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(Error::NoEntry) => Ok(None),
            Err(error) => Err(anyhow!("couldn't read the backup key from {}: {error}{}", super::NAME, super::HINT)),
        }
    }

    #[cfg(test)]
    pub fn delete(keychain: &Keychain) {
        entry(keychain).unwrap().delete_credential().unwrap();
    }

    fn entry(keychain: &Keychain) -> Result<Entry> {
        let store: Arc<CredentialStore> = open().map_err(|error| anyhow!("couldn't open {}: {error}{}", super::NAME, super::HINT))?;
        let modifiers = HashMap::from([("label", keychain.label.as_str())]);
        Entry::new_in_store_with_modifiers(&store, SERVICE, &keychain.account, &modifiers)
            .or_else(|_| Entry::new_in_store(&store, SERVICE, &keychain.account))
            .map_err(|error| anyhow!("couldn't open the entry in {}: {error}", super::NAME))
    }

    #[cfg(target_os = "macos")]
    fn open() -> keyring_core::Result<Arc<CredentialStore>> {
        apple_native_keyring_store::keychain::Store::new().map(|store| store as Arc<CredentialStore>)
    }

    #[cfg(target_os = "windows")]
    fn open() -> keyring_core::Result<Arc<CredentialStore>> {
        windows_native_keyring_store::Store::new().map(|store| store as Arc<CredentialStore>)
    }

    #[cfg(target_os = "linux")]
    fn open() -> keyring_core::Result<Arc<CredentialStore>> {
        zbus_secret_service_keyring_store::Store::new().map(|store| store as Arc<CredentialStore>)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
mod native {
    use anyhow::{Result, bail};

    use super::Keychain;

    pub fn store(_keychain: &Keychain, _secret: &str) -> Result<()> {
        unsupported()
    }

    pub fn load(_keychain: &Keychain) -> Result<Option<String>> {
        unsupported()
    }

    fn unsupported<T>() -> Result<T> {
        bail!("innship can't use the system keychain on this platform; set backup = \"file\" or \"1password\" in [keys]")
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn keychain(name: &str) -> Keychain {
        Keychain::new(&Project {
            name: name.into(),
            bucket: None,
            prefix: String::new(),
            dir: PathBuf::new(),
        })
    }

    #[test]
    fn rejects_entries_that_arent_keys() {
        let error = keychain("example").parse("not a key").unwrap_err();
        assert!(error.to_string().contains("\"example backup key\""));
    }

    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    #[test]
    #[ignore = "uses the real system keychain"]
    fn stores_and_loads_in_the_system_keychain() {
        let keychain = keychain(&format!("innship-test-{}", std::process::id()));
        let key = SecretKey::from_seed([7; 32]);
        keychain.store(&key).unwrap();
        assert_eq!(keychain.load().unwrap().public(), key.public());
        let other = SecretKey::from_seed([8; 32]);
        keychain.store(&other).unwrap();
        assert_eq!(keychain.load().unwrap().public(), other.public());
        native::delete(&keychain);
        assert!(keychain.load().is_err());
    }
}
