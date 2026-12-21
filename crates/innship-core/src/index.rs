use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{Freshness, Manifest, Revoked, SCHEMA, Version, offered};

/// The signed list of every public release, beside the channel pointers.
pub const INDEX: &str = "index.json";
/// Where key rotations are kept, one file per epoch that never changes once written.
pub const KEYS: &str = "keys";

/// The storage key of the rotation to `epoch`.
pub fn rotation_key(epoch: u64) -> String {
    format!("{KEYS}/{epoch}.json")
}

/// The epoch a storage key under [`KEYS`] names, if it names one.
pub fn rotation_epoch(key: &str) -> Option<u64> {
    let epoch = key.strip_prefix(KEYS)?.strip_prefix('/')?.strip_suffix(".json")?;
    epoch.parse::<u64>().ok().filter(|e| *e > 0 && epoch == e.to_string())
}

/// What rotations are signed over in place of the project's context, so a release signature never passes as one.
pub fn rotation_context(context: &[u8]) -> Vec<u8> {
    [context, b"key-rotation\n"].concat()
}

/// What the signing key's co-signature on a rotation is made over.
pub fn cosign_context(context: &[u8]) -> Vec<u8> {
    [context, b"key-rotation-cosign\n"].concat()
}

/// Appended to a rotation's storage key for the signing key's co-signature.
pub const COSIG: &str = ".cosig";

/// How long a rotation signed with only the backup key waits before clients trust the keys it names: three days.
pub const ROTATION_WAIT: u64 = 3 * 24 * 60 * 60;

/// Every public release with the channels it has been on, so a client can pick the newest one it can run, and list
/// versions to choose from. Private builds are never listed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Index {
    pub schema: u32,
    pub name: String,
    /// Each channel's current public release.
    pub channels: BTreeMap<String, String>,
    /// Newest first.
    pub releases: Vec<Listed>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_below: Option<String>,
    #[serde(flatten)]
    pub freshness: Freshness,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Listed {
    #[serde(flatten)]
    pub release: Manifest,
    /// Every channel that has pointed at this release.
    #[serde(default)]
    pub channels: Vec<String>,
}

impl Index {
    pub fn new(name: &str) -> Self {
        Self {
            schema: SCHEMA,
            name: name.into(),
            channels: BTreeMap::new(),
            releases: Vec::new(),
            revoked: Vec::new(),
            revoked_below: None,
            freshness: Freshness::default(),
        }
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let index: Self = serde_json::from_slice(bytes).map_err(|e| format!("the index isn't readable: {e}"))?;
        if index.schema != SCHEMA {
            return Err(format!("the index is schema {}, this build reads {SCHEMA}", index.schema));
        }
        for listed in &index.releases {
            let release = Manifest::parse(&listed.release.to_json())?;
            if release.name != index.name || release.is_private() || release.channel.is_some() {
                return Err(format!("the index lists {} wrongly", release.version));
            }
        }
        if index.revoked_below.as_deref().is_some_and(|v| Version::parse(v).is_none()) {
            return Err("the index's revoked_below isn't a version".into());
        }
        Ok(index)
    }

    pub fn to_json(&self) -> Vec<u8> {
        let mut json = serde_json::to_vec_pretty(self).expect("indexes always serialize");
        json.push(b'\n');
        json
    }

    pub fn revocations(&self) -> Revoked {
        Revoked::from_fields(&self.revoked, self.revoked_below.as_deref())
    }

    pub fn set_revocations(&mut self, revoked: &Revoked) {
        (self.revoked, self.revoked_below) = revoked.fields();
    }

    /// The listed release with this version.
    pub fn get(&self, version: &Version) -> Option<&Listed> {
        self.releases
            .iter()
            .find(|listed| listed.release.parsed_version().as_ref() == Ok(version))
    }

    /// Adds `release`, or finds it, and records that `channel` points at it.
    pub fn record(&mut self, release: &Manifest, channel: &str) {
        let version = release.parsed_version().ok();
        let at = match self.releases.iter().position(|l| l.release.parsed_version().ok() == version) {
            Some(at) => at,
            None => {
                self.releases.push(Listed {
                    release: release.release(),
                    channels: Vec::new(),
                });
                self.releases
                    .sort_by_key(|listed| std::cmp::Reverse(listed.release.parsed_version().ok()));
                self.releases
                    .iter()
                    .position(|l| l.release.parsed_version().ok() == version)
                    .expect("just added")
            }
        };
        let channels = &mut self.releases[at].channels;
        if !channels.iter().any(|c| c == channel) {
            channels.push(channel.into());
            channels.sort();
        }
        self.channels.insert(channel.into(), release.version.clone());
    }

    /// The newest release that has been on `channel`, isn't revoked and passes `accept`. With `current`, only one a
    /// client running it should move to.
    pub fn pick(&self, channel: &str, current: Option<&Version>, accept: impl Fn(&Manifest) -> bool) -> Option<&Manifest> {
        let revoked = self.revocations();
        self.releases
            .iter()
            .filter(|listed| listed.channels.iter().any(|c| c == channel))
            .map(|listed| &listed.release)
            .filter(|release| accept(release))
            .filter_map(|release| Some((release.parsed_version().ok()?, release)))
            .filter(|(version, _)| !revoked.contains(version))
            .filter(|(version, _)| current.is_none_or(|current| offered(version, Some(channel), &revoked, current)))
            .max_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, release)| release)
    }

    /// Every release that isn't revoked, newest first.
    pub fn available(&self) -> impl Iterator<Item = &Listed> {
        let revoked = self.revocations();
        self.releases
            .iter()
            .filter(move |listed| listed.release.parsed_version().is_ok_and(|v| !revoked.contains(&v)))
    }
}

/// Names the key that signs a project's releases from `epoch` on, retiring every earlier one. Signed with the
/// project's backup key, so a client that pins the backup key can follow a rotation away from a lost or leaked
/// signing key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotation {
    pub schema: u32,
    pub name: String,
    /// Counts up from 1. The project's first key is epoch 0.
    pub epoch: u64,
    /// The new public key, in base64.
    pub key: String,
    pub issued: u64,
    /// The storage key and SHA-256 of every release manifest the new key may re-sign. Anything else is dropped.
    #[serde(default)]
    pub releases: BTreeMap<String, String>,
    /// A new backup public key, in base64, which signs every later rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
}

/// The keys a project's rotations have settled on: the signing key it trusts, the backup key that signs the next
/// rotation, and the epoch of the last rotation that took effect.
#[derive(Clone, Debug, PartialEq)]
pub struct Trusted {
    pub key: crate::PublicKey,
    pub backup: crate::PublicKey,
    pub epoch: u64,
}

/// One rotation as read from storage: `keys/<epoch>.json`, its backup key signature, and the signing key's
/// co-signature when it has one.
#[derive(Clone, Debug, Default)]
pub struct RotationFile {
    pub epoch: u64,
    pub bytes: Vec<u8>,
    pub signature: Vec<u8>,
    pub cosignature: Option<Vec<u8>>,
}

/// Where a walk through a project's rotations ends up.
#[derive(Clone, Debug, PartialEq)]
pub struct Chain {
    pub trusted: Trusted,
    /// Every rotation that took effect, oldest first.
    pub followed: Vec<KeyRotation>,
    /// A rotation signed with only the backup key that hasn't waited long enough yet. While there is one, the old
    /// signing key is retired and the new one isn't trusted yet, so nothing verifies.
    pub pending: Option<KeyRotation>,
    /// Rotations signed with only the backup key that a later rotation replaced before they took effect.
    pub overridden: Vec<u64>,
    /// Epochs taken by files the trusted backup key didn't sign.
    pub skipped: Vec<u64>,
}

impl Chain {
    /// The signing key to verify with, or None while a rotation is pending.
    pub fn key(&self) -> Option<&crate::PublicKey> {
        self.pending.is_none().then_some(&self.trusted.key)
    }

    /// The epoch the next rotation goes at.
    pub fn next(&self, files: &[RotationFile]) -> u64 {
        files.last().map_or(self.trusted.epoch, |file| file.epoch.max(self.trusted.epoch)) + 1
    }
}

impl Trusted {
    /// Checks a rotation file against these keys: Some with true when both the backup key and the signing key signed
    /// it, Some with false when only the backup key did, None when it isn't a rotation of this project at its epoch.
    pub fn check(&self, name: &str, context: &[u8], file: &RotationFile) -> Option<(KeyRotation, bool)> {
        if file.epoch <= self.epoch || !self.backup.verify(&rotation_context(context), &file.bytes, &file.signature) {
            return None;
        }
        let rotation = KeyRotation::parse(&file.bytes)
            .ok()
            .filter(|r| r.name == name && r.epoch == file.epoch)?;
        let cosigned = file
            .cosignature
            .as_ref()
            .is_some_and(|cosignature| self.key.verify(&cosign_context(context), &file.bytes, cosignature));
        Some((rotation, cosigned))
    }

    fn apply(&mut self, rotation: &KeyRotation) -> bool {
        let Ok(key) = crate::PublicKey::parse(&rotation.key) else {
            return false;
        };
        let backup = match &rotation.backup {
            Some(backup) => match crate::PublicKey::parse(backup) {
                Ok(backup) => backup,
                Err(_) => return false,
            },
            None => self.backup.clone(),
        };
        (self.key, self.backup, self.epoch) = (key, backup, rotation.epoch);
        true
    }

    /// Walks `files`, the rotations after these keys' epoch in order. A rotation both keys signed takes effect at
    /// once and replaces any pending one. One signed with only the backup key retires the signing key at once, and
    /// takes effect once `waited` says it has waited long enough, before the files after it are checked, unless one
    /// of them replaces it first. Anything else is skipped, so whoever can write to storage can't block a rotation by
    /// taking its place.
    pub fn walk(self, name: &str, context: &[u8], files: &[RotationFile], waited: impl Fn(&KeyRotation) -> bool) -> Chain {
        let mut chain = Chain {
            trusted: self,
            followed: Vec::new(),
            pending: None,
            overridden: Vec::new(),
            skipped: Vec::new(),
        };
        for file in files {
            if let Some(pending) = chain.pending.take_if(|pending| waited(pending)) {
                chain.settle(pending);
            }
            match chain.trusted.check(name, context, file) {
                Some((rotation, true)) => {
                    if chain.trusted.apply(&rotation) {
                        chain.overridden.extend(chain.pending.take().map(|p| p.epoch));
                        chain.followed.push(rotation);
                    } else {
                        chain.skipped.push(file.epoch);
                    }
                }
                Some((rotation, false)) => {
                    chain.overridden.extend(chain.pending.replace(rotation).map(|p| p.epoch));
                }
                None if file.epoch > chain.trusted.epoch => chain.skipped.push(file.epoch),
                None => {}
            }
        }
        if let Some(pending) = chain.pending.take_if(|pending| waited(pending)) {
            chain.settle(pending);
        }
        chain
    }
}

impl Chain {
    fn settle(&mut self, pending: KeyRotation) {
        match self.trusted.apply(&pending) {
            true => self.followed.push(pending),
            false => self.skipped.push(pending.epoch),
        }
    }
}

impl KeyRotation {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let rotation: Self = serde_json::from_slice(bytes).map_err(|e| format!("the key rotation isn't readable: {e}"))?;
        if rotation.schema != SCHEMA {
            return Err(format!("the key rotation is schema {}", rotation.schema));
        }
        if rotation.epoch == 0 {
            return Err("key rotations start at epoch 1".into());
        }
        crate::PublicKey::parse(&rotation.key).map_err(|e| e.to_string())?;
        if let Some(backup) = &rotation.backup {
            crate::PublicKey::parse(backup).map_err(|e| e.to_string())?;
        }
        let manifest = format!("/{}", crate::MANIFEST);
        let hex = |sha: &str| sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if let Some((key, _)) = rotation.releases.iter().find(|(key, sha)| !key.ends_with(&manifest) || !hex(sha)) {
            return Err(format!("the key rotation keeps {key:?} wrongly"));
        }
        Ok(rotation)
    }

    pub fn to_json(&self) -> Vec<u8> {
        let mut json = serde_json::to_vec_pretty(self).expect("rotations always serialize");
        json.push(b'\n');
        json
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FileEntry, STABLE};

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    fn release(version: &str, os: &str) -> Manifest {
        let files = BTreeMap::from([("app.tar.gz".to_owned(), FileEntry::public("ab".repeat(32), 1))]);
        let mut release = Manifest::new("app", &v(version), files);
        release.requires.insert("os".into(), os.into());
        release
    }

    #[test]
    fn picks_the_newest_release_a_client_can_run() {
        let mut index = Index::new("app");
        index.record(&release("1.0.0", "1.0.0"), STABLE);
        index.record(&release("1.1.0", "1.0.0"), STABLE);
        index.record(&release("1.2.0", "2.0.0"), STABLE);
        index.record(&release("1.3.0-beta.1", "1.0.0"), "beta");
        index.record(&release("1.2.0", "2.0.0"), "beta");
        let index = Index::parse(&index.to_json()).unwrap();
        assert_eq!(index.releases[0].release.version, "1.3.0-beta.1");
        assert_eq!(index.get(&v("1.2.0")).unwrap().channels, ["beta", STABLE]);
        assert_eq!(index.channels["beta"], "1.2.0");

        let os = |version: &str| {
            let provided = BTreeMap::from([("os".to_owned(), v(version))]);
            move |release: &Manifest| release.runs_on(&provided)
        };
        let pick = |channel: &str, current: Option<&str>, os_version: &str| {
            index
                .pick(channel, current.map(v).as_ref(), os(os_version))
                .map(|r| r.version.clone())
        };
        assert_eq!(pick(STABLE, None, "2.0.0").as_deref(), Some("1.2.0"));
        assert_eq!(pick(STABLE, None, "1.5.0").as_deref(), Some("1.1.0"));
        assert_eq!(pick(STABLE, Some("1.0.0"), "1.5.0").as_deref(), Some("1.1.0"));
        assert_eq!(pick(STABLE, Some("1.1.0"), "1.5.0"), None);
        assert_eq!(pick("beta", None, "1.5.0").as_deref(), Some("1.3.0-beta.1"));

        let mut revoked = index.clone();
        let mut list = Revoked::default();
        list.add(v("1.1.0"));
        revoked.set_revocations(&list);
        assert_eq!(
            revoked.pick(STABLE, Some(&v("1.1.0")), os("1.5.0")).map(|r| r.version.as_str()),
            Some("1.0.0")
        );
        assert_eq!(revoked.available().count(), 3);
    }

    #[test]
    fn names_and_checks_rotations() {
        assert_eq!(rotation_key(3), "keys/3.json");
        assert_eq!(rotation_epoch("keys/3.json"), Some(3));
        for bad in ["keys/0.json", "keys/03.json", "keys/3.json.sig", "keys/x.json", "keys.json"] {
            assert_eq!(rotation_epoch(bad), None, "{bad}");
        }
        let rotation = KeyRotation {
            schema: SCHEMA,
            name: "app".into(),
            epoch: 1,
            key: crate::SecretKey::from_seed([1; 32]).public().encode(),
            issued: 1,
            releases: BTreeMap::from([("1.0.0/manifest.json".to_owned(), "ab".repeat(32))]),
            backup: None,
        };
        assert_eq!(KeyRotation::parse(&rotation.to_json()).unwrap(), rotation);
        let bad = [
            KeyRotation {
                epoch: 0,
                ..rotation.clone()
            },
            KeyRotation {
                releases: BTreeMap::from([("1.0.0/app.tar.gz".to_owned(), "ab".repeat(32))]),
                ..rotation.clone()
            },
            KeyRotation {
                releases: BTreeMap::from([("1.0.0/manifest.json".to_owned(), "AB".repeat(32))]),
                ..rotation
            },
        ];
        for bad in bad {
            assert!(KeyRotation::parse(&bad.to_json()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn walks_rotations_by_who_signed_them() {
        let key = |seed| crate::SecretKey::from_seed([seed; 32]);
        let (first, second, third, thief) = (key(1), key(2), key(3), key(4));
        let (backup, next_backup, thief_backup) = (key(8), key(9), key(10));
        let context = b"app/v1\n";
        let file = |epoch,
                    to: &crate::SecretKey,
                    new_backup: Option<&crate::SecretKey>,
                    by: &crate::SecretKey,
                    cosign: Option<&crate::SecretKey>| {
            let rotation = KeyRotation {
                schema: SCHEMA,
                name: "app".into(),
                epoch,
                key: to.public().encode(),
                issued: 1,
                releases: BTreeMap::new(),
                backup: new_backup.map(|b| b.public().encode()),
            };
            let bytes = rotation.to_json();
            RotationFile {
                epoch,
                signature: by.sign(&rotation_context(context), &bytes),
                cosignature: cosign.map(|k| k.sign(&cosign_context(context), &bytes)),
                bytes,
            }
        };
        let start = Trusted {
            key: first.public(),
            backup: backup.public(),
            epoch: 0,
        };
        let walk = |files: &[RotationFile], waited: bool| start.clone().walk("app", context, files, |_| waited);

        let cosigned = [file(1, &second, Some(&next_backup), &backup, Some(&first))];
        let chain = walk(&cosigned, false);
        assert_eq!(chain.key(), Some(&second.public()));
        assert_eq!((chain.trusted.backup.clone(), chain.trusted.epoch), (next_backup.public(), 1));

        let wrong_cosigner = [file(1, &second, None, &backup, Some(&second))];
        assert!(walk(&wrong_cosigner, false).pending.is_some());

        let breach = [file(1, &second, None, &backup, None)];
        let chain = walk(&breach, false);
        assert_eq!((chain.key(), chain.trusted.epoch), (None, 0));
        assert_eq!(chain.pending.as_ref().map(|p| p.epoch), Some(1));
        let chain = walk(&breach, true);
        assert_eq!((chain.key(), chain.trusted.epoch), (Some(&second.public()), 1));

        let overridden = [
            file(1, &thief, Some(&thief_backup), &backup, None),
            file(2, &first, Some(&next_backup), &backup, Some(&first)),
            file(3, &third, None, &next_backup, Some(&first)),
        ];
        let chain = walk(&overridden, false);
        assert_eq!(chain.key(), Some(&third.public()));
        assert_eq!((chain.trusted.backup.clone(), chain.trusted.epoch), (next_backup.public(), 3));
        assert_eq!((chain.overridden.clone(), chain.skipped.clone()), (vec![1], vec![]));
        let too_late = walk(&overridden, true);
        assert_eq!((too_late.key(), too_late.trusted.epoch), (Some(&thief.public()), 1));
        assert_eq!(too_late.skipped, [2, 3]);

        let after_breach = [
            file(1, &second, None, &backup, None),
            file(2, &second, Some(&next_backup), &backup, Some(&second)),
        ];
        let chain = walk(&after_breach, true);
        assert_eq!((chain.key(), chain.trusted.epoch), (Some(&second.public()), 2));
        assert_eq!(chain.trusted.backup, next_backup.public());
        let chain = walk(&after_breach, false);
        assert_eq!((chain.key(), chain.pending.as_ref().map(|p| p.epoch)), (None, Some(2)));

        let thief_cosigns = [
            file(1, &thief, Some(&thief_backup), &backup, None),
            file(2, &thief, None, &thief_backup, Some(&thief)),
        ];
        let chain = walk(&thief_cosigns, false);
        assert_eq!((chain.key(), chain.skipped.clone()), (None, vec![2]));
        let chain = walk(&thief_cosigns, true);
        assert_eq!((chain.key(), chain.trusted.epoch), (Some(&thief.public()), 2));

        let junk = RotationFile {
            epoch: 1,
            bytes: b"junk".to_vec(),
            ..Default::default()
        };
        let chain = walk(&[junk, file(2, &second, None, &backup, Some(&first))], false);
        assert_eq!((chain.key(), chain.skipped.clone()), (Some(&second.public()), vec![1]));
        assert_eq!(chain.next(&[]), 3);

        let other_project = [file(1, &second, None, &backup, Some(&first))];
        let chain = start.clone().walk("other", context, &other_project, |_| true);
        assert_eq!((chain.key(), chain.skipped.clone()), (Some(&first.public()), vec![1]));
    }

    #[test]
    fn refuses_private_builds_and_other_projects() {
        let mut index = Index::new("app");
        let mut private = release("1.0.0", "1.0.0");
        private.name = "other".into();
        index.releases.push(Listed {
            release: private,
            channels: vec![STABLE.into()],
        });
        assert!(Index::parse(&index.to_json()).is_err());
    }
}
