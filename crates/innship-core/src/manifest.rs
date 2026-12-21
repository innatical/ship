use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::Version;

/// The manifest format this crate writes and reads.
pub const SCHEMA: u32 = 1;
/// The channel clients follow unless told otherwise. A client on a release version never moves to a pre-release on it.
pub const STABLE: &str = "stable";
/// The name of each version's manifest, beside its files.
pub const MANIFEST: &str = "manifest.json";
/// Appended to a file's name for its detached signature.
pub const SIG: &str = ".sig";

/// A signed description of one release. Under `<version>/` or `private/<build>/` it has no channel; a channel pointer
/// is the same manifest with its channel and the current revoked list. A private build has a `build` id and every
/// file is encrypted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub schema: u32,
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    pub files: BTreeMap<String, FileEntry>,
    #[serde(default)]
    pub revoked: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub sha256: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted: Option<Encrypted>,
}

/// How a private build's file is stored: its path under the prefix, the ciphertext's SHA-256 and size, and the
/// nonce prefix it was encrypted with, in base64url.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Encrypted {
    pub scheme: String,
    pub nonce: String,
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

impl FileEntry {
    pub fn public(sha256: String, size: u64) -> Self {
        Self {
            sha256,
            size,
            encrypted: None,
        }
    }
}

/// Where a private build's files and manifest live under the storage prefix.
pub fn private_dir(build: &str) -> String {
    format!("private/{build}")
}

/// Build ids are base64url, so they're safe in paths and never look like versions.
pub fn valid_build_id(build: &str) -> bool {
    (16..=64).contains(&build.len()) && build.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Where a file lives under the storage prefix.
pub fn file_key(version: &Version, file: &str) -> String {
    format!("{version}/{file}")
}

/// Where a channel's pointer lives under the storage prefix.
pub fn channel_key(channel: &str) -> String {
    format!("channels/{channel}.json")
}

/// Channel names are short lowercase words, so they're safe in paths and URLs.
pub fn valid_channel(channel: &str) -> bool {
    !channel.is_empty()
        && channel.len() <= 64
        && channel
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// File names are plain names, never paths, and never collide with the manifest or a signature.
pub fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('.')
        && name != MANIFEST
        && !name.ends_with(SIG)
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
}

impl Manifest {
    pub fn new(name: &str, version: &Version, files: BTreeMap<String, FileEntry>) -> Self {
        Self {
            schema: SCHEMA,
            name: name.into(),
            version: version.to_string(),
            build: None,
            channel: None,
            files,
            revoked: Vec::new(),
        }
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let manifest: Self = serde_json::from_slice(bytes).map_err(|e| format!("the manifest isn't readable: {e}"))?;
        if manifest.schema != SCHEMA {
            return Err(format!("the manifest is schema {}, this build reads {SCHEMA}", manifest.schema));
        }
        manifest.parsed_version()?;
        manifest.check_files()?;
        Ok(manifest)
    }

    fn check_files(&self) -> Result<(), String> {
        for (name, file) in &self.files {
            if !valid_file_name(name) {
                return Err(format!("the manifest names a file {name:?}"));
            }
            match (&self.build, &file.encrypted) {
                (None, None) => {}
                (Some(build), Some(encrypted)) => {
                    let dir = format!("{}/", private_dir(build));
                    let id = encrypted.path.strip_prefix(&dir).unwrap_or_default();
                    if !valid_build_id(build) || !valid_build_id(id) {
                        return Err(format!("{name} isn't stored inside its private build"));
                    }
                    if encrypted.scheme != crate::content::SCHEME {
                        return Err(format!("{name} uses {:?}, which this build can't decrypt", encrypted.scheme));
                    }
                }
                _ => return Err(format!("{name} must be encrypted exactly when the release is a private build")),
            }
        }
        Ok(())
    }

    /// Whether this is a private build.
    pub fn is_private(&self) -> bool {
        self.build.is_some()
    }

    /// Where this release's manifest lives under the storage prefix.
    pub fn manifest_key(&self) -> Result<String, String> {
        Ok(match &self.build {
            Some(build) => format!("{}/{MANIFEST}", private_dir(build)),
            None => file_key(&self.parsed_version()?, MANIFEST),
        })
    }

    /// Where a file of this release lives under the storage prefix.
    pub fn file_path(&self, name: &str) -> Option<String> {
        let file = self.files.get(name)?;
        match &file.encrypted {
            Some(encrypted) => Some(encrypted.path.clone()),
            None => Some(file_key(&self.parsed_version().ok()?, name)),
        }
    }

    pub fn to_json(&self) -> Vec<u8> {
        let mut json = serde_json::to_vec_pretty(self).expect("manifests always serialize");
        json.push(b'\n');
        json
    }

    pub fn parsed_version(&self) -> Result<Version, String> {
        Version::parse(&self.version).ok_or_else(|| format!("the manifest's version {:?} isn't readable", self.version))
    }

    pub fn is_revoked(&self, version: &Version) -> bool {
        self.revoked.iter().any(|r| Version::parse(r).as_ref() == Some(version))
    }

    /// This release as a pointer for `channel`, carrying `revoked`.
    pub fn for_channel(&self, channel: &str, revoked: &[Version]) -> Self {
        let mut revoked = revoked.to_vec();
        revoked.sort();
        revoked.dedup();
        Self {
            channel: Some(channel.into()),
            revoked: revoked.iter().map(Version::to_string).collect(),
            ..self.clone()
        }
    }

    /// Whether a client running `current` should move to this pointer's release. Clients only move forward, except
    /// off a revoked version, and a release on the stable channel never moves to a pre-release.
    pub fn offers(&self, current: &Version) -> bool {
        let Ok(target) = self.parsed_version() else {
            return false;
        };
        if self.is_revoked(&target) || target == *current {
            return false;
        }
        if self.is_revoked(current) {
            return true;
        }
        if target < *current {
            return false;
        }
        !(self.channel.as_deref() == Some(STABLE) && target.is_prerelease() && !current.is_prerelease())
    }
}

/// The release a channel falls back to when `revoked` is pulled: the newest earlier one that isn't revoked, and
/// never a pre-release on the stable channel.
pub fn fallback<'a>(channel: &str, revoked: &Version, published: &'a [Version], all_revoked: &[Version]) -> Option<&'a Version> {
    published
        .iter()
        .filter(|v| *v < revoked && !all_revoked.contains(v))
        .filter(|v| channel != STABLE || !v.is_prerelease())
        .max()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    fn pointer(version: &str, channel: &str, revoked: &[&str]) -> Manifest {
        let revoked: Vec<Version> = revoked.iter().map(|r| v(r)).collect();
        Manifest::new("app", &v(version), BTreeMap::new()).for_channel(channel, &revoked)
    }

    #[test]
    fn round_trips_json() {
        let mut files = BTreeMap::new();
        files.insert("app.dmg".into(), FileEntry::public("ab".repeat(32), 3));
        let manifest = Manifest::new("app", &v("v1.2.3"), files).for_channel("beta", &[v("1.2.0"), v("1.1.0"), v("1.2.0")]);
        assert_eq!(manifest.version, "1.2.3");
        assert_eq!(manifest.revoked, ["1.1.0", "1.2.0"]);
        assert_eq!(Manifest::parse(&manifest.to_json()).unwrap(), manifest);
        let json: serde_json::Value = serde_json::from_slice(&Manifest::new("app", &v("1.0.0"), BTreeMap::new()).to_json()).unwrap();
        assert!(json.get("channel").is_none());
        assert_eq!(json["schema"], 1);
        assert!(Manifest::parse(br#"{"schema":2,"name":"a","version":"1.0.0","files":{}}"#).is_err());
        assert!(Manifest::parse(br#"{"schema":1,"name":"a","version":"1.0","files":{}}"#).is_err());
    }

    #[test]
    fn moves_forward_only() {
        let stable = pointer("1.2.0", STABLE, &[]);
        assert!(stable.offers(&v("1.1.0")));
        assert!(stable.offers(&v("1.2.0-beta.3")));
        assert!(!stable.offers(&v("1.2.0")));
        assert!(!stable.offers(&v("1.3.0")));
        assert!(!stable.offers(&v("1.2.0+other")));
    }

    #[test]
    fn keeps_stable_off_prereleases() {
        assert!(!pointer("1.3.0-beta.1", STABLE, &[]).offers(&v("1.2.0")));
        assert!(pointer("1.3.0-beta.2", STABLE, &[]).offers(&v("1.3.0-beta.1")));
        assert!(pointer("1.3.0-beta.1", "beta", &[]).offers(&v("1.2.0")));
    }

    #[test]
    fn moves_off_revoked_versions() {
        let pointer = pointer("1.1.0", STABLE, &["1.2.0"]);
        assert!(pointer.offers(&v("1.2.0")));
        assert!(pointer.offers(&v("v1.2.0+build")));
        assert!(!pointer.offers(&v("1.3.0")));
        assert!(pointer.offers(&v("1.0.0")));
    }

    #[test]
    fn never_offers_a_revoked_release() {
        assert!(!pointer("1.2.0", STABLE, &["1.2.0"]).offers(&v("1.0.0")));
    }

    #[test]
    fn falls_back_to_the_newest_earlier_release() {
        let published = [v("1.0.0"), v("1.1.0"), v("1.2.0-beta.1"), v("1.2.0"), v("1.3.0")];
        let pick = |channel: &str, revoking: &str, revoked: &[&str]| {
            let revoked: Vec<Version> = revoked.iter().map(|r| v(r)).collect();
            fallback(channel, &v(revoking), &published, &revoked).map(Version::to_string)
        };
        assert_eq!(pick(STABLE, "1.2.0", &["1.2.0"]).as_deref(), Some("1.1.0"));
        assert_eq!(pick("beta", "1.2.0", &["1.2.0"]).as_deref(), Some("1.2.0-beta.1"));
        assert_eq!(pick(STABLE, "1.2.0", &["1.2.0", "1.1.0"]).as_deref(), Some("1.0.0"));
        assert_eq!(pick(STABLE, "1.0.0", &["1.0.0"]), None);
    }

    #[test]
    fn checks_names() {
        assert!(valid_channel("stable") && valid_channel("beta-2"));
        assert!(!valid_channel("Beta") && !valid_channel("a/b") && !valid_channel(""));
        assert!(valid_file_name("app-macos.dmg") && valid_file_name("app-windows-x86_64.exe"));
        for bad in ["manifest.json", "a.sig", "../x", "a/b", ".hidden", "a b"] {
            assert!(!valid_file_name(bad), "{bad}");
        }
    }

    #[test]
    fn checks_private_builds() {
        let build = "AAECAwQFBgcICQoLDA0ODw";
        let mut manifest = Manifest::new("app", &v("1.0.0"), BTreeMap::new());
        manifest.build = Some(build.into());
        let mut file = FileEntry::public("ab".repeat(32), 3);
        file.encrypted = Some(Encrypted {
            scheme: crate::content::SCHEME.into(),
            nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            path: format!("private/{build}/EBESExQVFhcYGRobHB0eHw"),
            sha256: "cd".repeat(32),
            size: 19,
        });
        manifest.files.insert("app.exe".into(), file.clone());
        assert_eq!(Manifest::parse(&manifest.to_json()).unwrap(), manifest);
        assert_eq!(manifest.manifest_key().unwrap(), format!("private/{build}/manifest.json"));
        assert_eq!(
            manifest.file_path("app.exe").unwrap(),
            format!("private/{build}/EBESExQVFhcYGRobHB0eHw")
        );

        let mut escaped = manifest.clone();
        escaped.files.get_mut("app.exe").unwrap().encrypted.as_mut().unwrap().path = "1.0.0/app.exe".into();
        assert!(Manifest::parse(&escaped.to_json()).is_err());
        let mut plain = manifest.clone();
        plain.files.get_mut("app.exe").unwrap().encrypted = None;
        assert!(Manifest::parse(&plain.to_json()).is_err());
        let mut public = manifest.clone();
        public.build = None;
        assert!(Manifest::parse(&public.to_json()).is_err());
    }
}
