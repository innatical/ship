use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use innship_core::{
    Encrypted, FileEntry, Hashing, MANIFEST, Manifest, PublicKey, SIG, STABLE, SecretKey, Version, channel_key,
    content::{self, Encryptor, NONCE_PREFIX},
    fallback, file_key, private_dir, valid_build_id, valid_channel, valid_file_name,
};

use crate::storage::{Body, IMMUTABLE, POINTER, Storage, content_type};

/// Everything needed to read and write a project's releases.
pub struct Releases<'a> {
    pub name: &'a str,
    pub context: &'a [u8],
    pub public: &'a PublicKey,
    pub storage: &'a Storage,
}

pub struct Publish<'a> {
    pub version: &'a str,
    pub channel: Option<&'a str>,
    pub files: &'a [PathBuf],
    pub required: Vec<&'a str>,
    pub force: bool,
    pub private: bool,
    pub private_channels: Vec<&'a str>,
    pub content_secret: Option<[u8; 32]>,
    pub github: bool,
}

impl<'a> Publish<'a> {
    pub fn new(version: &'a str, files: &'a [PathBuf]) -> Self {
        Self {
            version,
            channel: None,
            files,
            required: Vec::new(),
            force: false,
            private: false,
            private_channels: Vec::new(),
            content_secret: None,
            github: false,
        }
    }
}

pub struct Published {
    pub version: Version,
    pub build: Option<String>,
    pub channel: String,
    pub manifest: Vec<u8>,
    pub signature: Vec<u8>,
    key: String,
}

/// A published release: public under `<version>/`, or a private build under `private/<build>/`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry {
    pub version: Version,
    pub build: Option<String>,
}

impl Entry {
    fn key(&self) -> String {
        match &self.build {
            Some(build) => format!("{}/{MANIFEST}", private_dir(build)),
            None => file_key(&self.version, MANIFEST),
        }
    }
}

fn random_id() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

impl Releases<'_> {
    fn read_signed(&self, key: &str) -> Result<Option<Manifest>> {
        let Some(bytes) = self.storage.get(key)? else {
            return Ok(None);
        };
        let signature = self
            .storage
            .get(&format!("{key}{SIG}"))?
            .with_context(|| format!("{key} has no signature"))?;
        if !self.public.verify(self.context, &bytes, &signature) {
            bail!("{key} isn't signed with the public key in innship.toml");
        }
        let manifest = Manifest::parse(&bytes)
            .map_err(anyhow::Error::msg)
            .with_context(|| key.to_owned())?;
        if manifest.name != self.name {
            bail!("{key} is for {}, not {}", manifest.name, self.name);
        }
        Ok(Some(manifest))
    }

    fn write_signed(&self, key: &str, manifest: &Manifest, secret: &SecretKey, cache: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let json = manifest.to_json();
        let signature = secret.sign(self.context, &json);
        self.storage
            .put(&format!("{key}{SIG}"), Body::Bytes(&signature), "application/octet-stream", cache)?;
        self.storage.put(key, Body::Bytes(&json), "application/json", cache)?;
        Ok((json, signature))
    }

    /// Every published release, oldest first, with a version's public release after its private builds.
    pub fn entries(&self) -> Result<Vec<Entry>> {
        let mut entries = Vec::new();
        for key in self.storage.list("")? {
            let Some(dir) = key.strip_suffix(&format!("/{MANIFEST}")) else {
                continue;
            };
            if let Some(build) = dir.strip_prefix("private/") {
                if valid_build_id(build)
                    && let Some(manifest) = self.read_signed(&key)?
                {
                    let version = manifest.parsed_version().map_err(anyhow::Error::msg)?;
                    entries.push(Entry {
                        version,
                        build: Some(build.to_owned()),
                    });
                }
            } else if !dir.contains('/')
                && let Some(version) = Version::parse(dir)
            {
                entries.push(Entry { version, build: None });
            }
        }
        entries.sort_by(|a, b| a.version.cmp(&b.version).then(b.build.cmp(&a.build)));
        Ok(entries)
    }

    /// The release named by a version or a private build id. A version means its public release when there is one,
    /// otherwise its only private build.
    pub fn find(&self, id: &str) -> Result<Manifest> {
        if Version::parse(id).is_none() {
            if !valid_build_id(id) {
                bail!("{id:?} is neither a version like 1.2.3 nor a build id");
            }
            return self
                .read_signed(&format!("{}/{MANIFEST}", private_dir(id)))?
                .with_context(|| format!("there's no private build {id}"));
        }
        let version = Version::parse(id).expect("checked above");
        let entries: Vec<Entry> = self.entries()?.into_iter().filter(|e| e.version == version).collect();
        let entry = match entries.iter().find(|e| e.build.is_none()) {
            Some(public) => public,
            None => match entries.as_slice() {
                [] => bail!("{version} isn't published"),
                [only] => only,
                _ => bail!(
                    "{version} has several private builds, so name one: {}",
                    entries.iter().filter_map(|e| e.build.as_deref()).collect::<Vec<_>>().join(", ")
                ),
            },
        };
        self.read_signed(&entry.key())?.with_context(|| format!("{version} vanished"))
    }

    /// Every channel's pointer, by channel name.
    pub fn channels(&self) -> Result<BTreeMap<String, Manifest>> {
        let mut channels = BTreeMap::new();
        for key in self.storage.list("channels/")? {
            let Some(channel) = key.strip_prefix("channels/").and_then(|k| k.strip_suffix(".json")) else {
                continue;
            };
            if let Some(manifest) = self.read_signed(&key)? {
                if manifest.channel.as_deref() != Some(channel) {
                    bail!("{key} is signed for channel {:?}", manifest.channel);
                }
                channels.insert(channel.to_owned(), manifest);
            }
        }
        Ok(channels)
    }

    fn revoked(channels: &BTreeMap<String, Manifest>) -> Vec<Version> {
        let mut revoked: Vec<Version> = channels
            .values()
            .flat_map(|m| &m.revoked)
            .filter_map(|r| Version::parse(r))
            .collect();
        revoked.sort();
        revoked.dedup();
        revoked
    }

    fn point(&self, channel: &str, release: &Manifest, revoked: &[Version], secret: &SecretKey) -> Result<()> {
        self.write_signed(&channel_key(channel), &release.for_channel(channel, revoked), secret, POINTER)?;
        Ok(())
    }

    fn check_move(&self, channel: &str, to: (&Version, bool), current: Option<&Manifest>, revoked: &[Version], force: bool) -> Result<()> {
        let (to_version, private) = (to.0.clone(), to.1);
        if !valid_channel(channel) {
            bail!("channel names are lowercase letters, digits, - and _");
        }
        if revoked.contains(&to_version) {
            bail!("{to_version} is revoked");
        }
        if force {
            return Ok(());
        }
        if channel == STABLE && to_version.is_prerelease() {
            bail!("{to_version} is a pre-release, so it can't go on {STABLE}; pass --force to do it anyway");
        }
        if channel == STABLE && private {
            bail!("{to_version} is a private build, and {STABLE} is for everyone; pass --force to do it anyway");
        }
        if let Some(current) = current
            && let Ok(now) = current.parsed_version()
            && now > to_version
            && !revoked.contains(&now)
        {
            bail!(
                "{channel} is on {now}, which is newer than {to_version}; clients only move forward, so revoke {now} instead, or pass --force"
            );
        }
        Ok(())
    }

    /// Uploads a release's files and signed manifest. [`Self::finish`] then points its channel at it.
    pub fn publish(&self, publish: &Publish, secret: &SecretKey) -> Result<Published> {
        let version = Version::parse(publish.version).with_context(|| format!("{:?} isn't a version like 1.2.3", publish.version))?;
        let channel = publish
            .channel
            .unwrap_or(if version.is_prerelease() { "beta" } else { STABLE })
            .to_owned();
        let private = publish.private || publish.private_channels.contains(&channel.as_str());
        if private && publish.github {
            bail!("private builds can't go on a GitHub release, which would publish them unencrypted");
        }
        let content_secret = match (private, publish.content_secret) {
            (true, None) => bail!("set {} to publish a private build", crate::config::CONTENT_SECRET),
            (true, secret) => secret,
            (false, _) => None,
        };
        let mut files = BTreeMap::new();
        let mut paths = BTreeMap::new();
        for path in publish.files {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .with_context(|| format!("{} has no file name", path.display()))?;
            if !valid_file_name(name) {
                bail!("{name} can't be published: use letters, digits, '.', '-', '_' and '+', and not manifest.json or *.sig");
            }
            if paths.insert(name.to_owned(), path.clone()).is_some() {
                bail!("two files are named {name}");
            }
            files.insert(name.to_owned(), hash(path)?);
        }
        if files.is_empty() {
            bail!("there are no files to publish");
        }
        let missing: Vec<_> = publish.required.iter().filter(|name| !files.contains_key(**name)).collect();
        if !missing.is_empty() {
            bail!("innship.toml's assets aren't all here: missing {missing:?}");
        }
        let channels = self.channels()?;
        let revoked = Self::revoked(&channels);
        self.check_move(&channel, (&version, private), channels.get(&channel), &revoked, publish.force)?;
        let mut manifest = Manifest::new(self.name, &version, files);

        let same = |existing: &Manifest| {
            existing.files.len() == manifest.files.len()
                && existing.files.iter().all(|(name, file)| {
                    manifest
                        .files
                        .get(name)
                        .is_some_and(|f| f.sha256 == file.sha256 && f.size == file.size)
                })
        };
        let entries: Vec<Entry> = self.entries()?.into_iter().filter(|e| e.version == version).collect();
        let existing = match entries.iter().find(|e| e.build.is_some() == private) {
            Some(entry) => self.read_signed(&entry.key())?,
            None if private && entries.iter().any(|e| e.build.is_none()) => {
                bail!("{version} is already public, so a private build of it would never be offered")
            }
            None => None,
        };
        let (key, json, signature) = match existing {
            Some(existing) if same(&existing) => {
                eprintln!("{version} is already published with these files");
                let key = existing.manifest_key().map_err(anyhow::Error::msg)?;
                let json = self.storage.get(&key)?.context("the manifest vanished")?;
                let signature = self.storage.get(&format!("{key}{SIG}"))?.context("the signature vanished")?;
                manifest = existing;
                (key, json, signature)
            }
            Some(_) => bail!("{version} is already published with other files; versions can't change, so publish a new one"),
            None => {
                match content_secret {
                    Some(content_secret) => self.upload_private(&mut manifest, &paths, &content_secret)?,
                    None => {
                        for (name, path) in &paths {
                            eprintln!("uploading {name}");
                            self.storage
                                .put(&file_key(&version, name), Body::File(path), content_type(name), IMMUTABLE)?;
                        }
                    }
                }
                let key = manifest.manifest_key().map_err(anyhow::Error::msg)?;
                let (json, signature) = self.write_signed(&key, &manifest, secret, IMMUTABLE)?;
                (key, json, signature)
            }
        };
        Ok(Published {
            version,
            build: manifest.build,
            channel,
            manifest: json,
            signature,
            key,
        })
    }

    fn upload_private(&self, manifest: &mut Manifest, paths: &BTreeMap<String, PathBuf>, content_secret: &[u8; 32]) -> Result<()> {
        let build = random_id()?;
        let key = content::content_key(content_secret, self.name, &build);
        let work = std::env::temp_dir().join(format!("innship-private-{build}"));
        std::fs::create_dir_all(&work)?;
        let uploaded = (|| -> Result<()> {
            for (name, path) in paths {
                let id = random_id()?;
                let mut prefix = [0; NONCE_PREFIX];
                getrandom::fill(&mut prefix).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
                let sealed = work.join(&id);
                let mut encryptor = Encryptor::new(&key, prefix, Hashing::new(File::create(&sealed)?));
                io::copy(&mut File::open(path)?, &mut encryptor)?;
                let (sha256, size, _) = encryptor.finish()?.finish();
                let stored = format!("{}/{id}", private_dir(&build));
                eprintln!("uploading {name} encrypted");
                self.storage
                    .put(&stored, Body::File(&sealed), "application/octet-stream", IMMUTABLE)?;
                let file = manifest.files.get_mut(name).expect("every path has an entry");
                file.encrypted = Some(Encrypted {
                    scheme: content::SCHEME.into(),
                    nonce: URL_SAFE_NO_PAD.encode(prefix),
                    path: stored,
                    sha256,
                    size,
                });
            }
            Ok(())
        })();
        let _ = std::fs::remove_dir_all(&work);
        uploaded?;
        manifest.build = Some(build);
        Ok(())
    }

    /// Points the published release's channel at it. Kept apart from [`Self::publish`] so other copies can go up first.
    pub fn finish(&self, published: &Published, secret: &SecretKey) -> Result<()> {
        let release = self.read_signed(&published.key)?.context("the release vanished")?;
        let revoked = Self::revoked(&self.channels()?);
        self.point(&published.channel, &release, &revoked, secret)
    }

    /// Points `channel` at a published release, named by its version or private build id.
    pub fn promote(&self, id: &str, channel: &str, force: bool, secret: &SecretKey) -> Result<Version> {
        let release = self.find(id)?;
        let channels = self.channels()?;
        let revoked = Self::revoked(&channels);
        let version = release.parsed_version().map_err(anyhow::Error::msg)?;
        self.check_move(channel, (&version, release.is_private()), channels.get(channel), &revoked, force)?;
        self.point(channel, &release, &revoked, secret)?;
        Ok(version)
    }

    /// Marks a version revoked on every channel and moves each channel on it back to the newest earlier release. A
    /// channel on a public release only falls back to public releases. Returns the channels that moved and where to.
    pub fn revoke(&self, id: &str, secret: &SecretKey) -> Result<Vec<(String, Version)>> {
        let version = match Version::parse(id) {
            Some(version) => version,
            None => self.find(id)?.parsed_version().map_err(anyhow::Error::msg)?,
        };
        let entries = self.entries()?;
        if !entries.iter().any(|e| e.version == version) {
            bail!("{version} isn't published");
        }
        let channels = self.channels()?;
        if channels.is_empty() {
            bail!("there are no channels to carry the revocation");
        }
        let mut revoked = Self::revoked(&channels);
        revoked.push(version.clone());
        revoked.sort();
        revoked.dedup();
        let mut plan = Vec::new();
        for (channel, pointer) in &channels {
            let on = pointer.parsed_version().map_err(anyhow::Error::msg)?;
            let release = if on == version || revoked.contains(&on) {
                let candidates: Vec<&Entry> = entries.iter().filter(|e| pointer.is_private() || e.build.is_none()).collect();
                let versions: Vec<Version> = candidates.iter().map(|e| e.version.clone()).collect();
                let target = fallback(channel, &on, &versions, &revoked)
                    .with_context(|| format!("{channel} has no earlier release to fall back to; publish a fixed one first"))?;
                let entry = candidates
                    .iter()
                    .filter(|e| e.version == *target)
                    .max_by_key(|e| e.build.is_none())
                    .expect("the target came from the candidates");
                self.read_signed(&entry.key())?.with_context(|| format!("{target} vanished"))?
            } else {
                pointer.clone()
            };
            plan.push((channel.clone(), release));
        }
        let mut moved = Vec::new();
        for (channel, release) in plan {
            let target = release.parsed_version().map_err(anyhow::Error::msg)?;
            if channels[&channel].version != release.version || channels[&channel].build != release.build {
                moved.push((channel.clone(), target));
            }
            self.point(&channel, &release, &revoked, secret)?;
        }
        Ok(moved)
    }

    /// A summary of the channels and releases.
    pub fn status(&self) -> Result<String> {
        let channels = self.channels()?;
        let revoked = Self::revoked(&channels);
        let describe = |version: &str, build: &Option<String>| match build {
            Some(build) => format!("{version} (private {build})"),
            None => version.to_owned(),
        };
        let mut out = String::from("channels\n");
        if channels.is_empty() {
            out.push_str("  (none)\n");
        }
        for (channel, pointer) in &channels {
            out.push_str(&format!("  {channel:<12} {}\n", describe(&pointer.version, &pointer.build)));
        }
        out.push_str("versions\n");
        let entries = self.entries()?;
        if entries.is_empty() {
            out.push_str("  (none)\n");
        }
        for entry in entries.iter().rev() {
            let mut tags: Vec<&str> = channels
                .iter()
                .filter(|(_, p)| Version::parse(&p.version).as_ref() == Some(&entry.version) && p.build == entry.build)
                .map(|(c, _)| c.as_str())
                .collect();
            if revoked.contains(&entry.version) {
                tags.push("revoked");
            }
            let line = format!("  {:<24} {}", describe(&entry.version.to_string(), &entry.build), tags.join(", "));
            out.push_str(line.trim_end());
            out.push('\n');
        }
        Ok(out)
    }
}

fn hash(path: &Path) -> Result<FileEntry> {
    let mut file = File::open(path).with_context(|| format!("couldn't open {}", path.display()))?;
    let mut hashing = Hashing::new(io::sink());
    let mut buf = vec![0; 1 << 16];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hashing.write_all(&buf[..read])?;
    }
    let (sha256, size, _) = hashing.finish();
    Ok(FileEntry::public(sha256, size))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        dir: PathBuf,
        storage: Storage,
        secret: SecretKey,
        public: PublicKey,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("innship-release-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("dist")).unwrap();
            let secret = SecretKey::from_seed([9; 32]);
            let public = secret.public();
            Self {
                storage: Storage::Dir(dir.join("store")),
                dir,
                secret,
                public,
            }
        }

        fn releases(&self) -> Releases<'_> {
            Releases {
                name: "app",
                context: b"app/v1\n",
                public: &self.public,
                storage: &self.storage,
            }
        }

        fn publish(&self, version: &str, channel: Option<&str>) -> Result<Published> {
            let file = self.dir.join("dist").join("app-linux-x86_64.AppImage");
            std::fs::write(&file, version).unwrap();
            let releases = self.releases();
            let files = [file];
            let published = releases.publish(
                &Publish {
                    channel,
                    ..Publish::new(version, &files)
                },
                &self.secret,
            )?;
            releases.finish(&published, &self.secret)?;
            Ok(published)
        }

        fn publish_private(&self, version: &str, channel: &str, contents: &str) -> Result<Published> {
            let file = self.dir.join("dist").join("app-linux-x86_64.AppImage");
            std::fs::write(&file, contents).unwrap();
            let files = [file];
            let releases = self.releases();
            let published = releases.publish(
                &Publish {
                    channel: Some(channel),
                    private_channels: vec!["testers"],
                    content_secret: Some([3; 32]),
                    ..Publish::new(version, &files)
                },
                &self.secret,
            )?;
            releases.finish(&published, &self.secret)?;
            Ok(published)
        }

        fn on(&self, channel: &str) -> String {
            self.releases().channels().unwrap()[channel].version.clone()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn publishes_promotes_and_revokes() {
        let f = Fixture::new("flow");
        let releases = f.releases();
        assert_eq!(f.publish("v1.0.0", None).unwrap().channel, STABLE);
        f.publish("1.1.0", None).unwrap();
        assert_eq!(f.publish("1.2.0-beta.1", None).unwrap().channel, "beta");
        assert_eq!(f.on(STABLE), "1.1.0");
        assert_eq!(f.on("beta"), "1.2.0-beta.1");

        assert!(f.publish("1.0.5", Some(STABLE)).is_err());
        assert!(releases.promote("1.2.0-beta.1", STABLE, false, &f.secret).is_err());
        releases.promote("1.1.0", "beta", true, &f.secret).unwrap();
        assert_eq!(f.on("beta"), "1.1.0");
        releases.promote("1.2.0-beta.1", "beta", false, &f.secret).unwrap();

        let moved = releases.revoke("1.1.0", &f.secret).unwrap();
        assert_eq!(moved, [(STABLE.to_owned(), Version::parse("1.0.0").unwrap())]);
        assert_eq!(f.on(STABLE), "1.0.0");
        assert_eq!(f.on("beta"), "1.2.0-beta.1");
        for pointer in releases.channels().unwrap().values() {
            assert_eq!(pointer.revoked, ["1.1.0"]);
        }
        assert!(releases.promote("1.1.0", STABLE, true, &f.secret).is_err());

        releases.revoke("1.2.0-beta.1", &f.secret).unwrap();
        assert_eq!(f.on("beta"), "1.0.0");
        assert!(releases.revoke("1.0.0", &f.secret).is_err());
        assert!(releases.revoke("3.0.0", &f.secret).is_err());

        let status = releases.status().unwrap();
        assert!(status.contains("1.1.0                    revoked"), "{status}");
        assert!(status.contains("1.0.0                    beta, stable"), "{status}");
    }

    #[test]
    fn keeps_versions_immutable() {
        let f = Fixture::new("immutable");
        f.publish("1.0.0", None).unwrap();
        f.publish("1.0.0", None).unwrap();
        std::fs::write(f.dir.join("dist/extra.zip"), "x").unwrap();
        let releases = f.releases();
        let files = [f.dir.join("dist/app-linux-x86_64.AppImage"), f.dir.join("dist/extra.zip")];
        let publish = Publish::new("1.0.0", &files);
        assert!(releases.publish(&publish, &f.secret).is_err());
    }

    #[test]
    fn requires_configured_assets_and_rejects_tampering() {
        let f = Fixture::new("assets");
        let files = [f.dir.join("dist/app.exe")];
        std::fs::write(&files[0], "x").unwrap();
        let publish = Publish {
            required: vec!["app-macos.dmg"],
            ..Publish::new("1.0.0", &files)
        };
        assert!(f.releases().publish(&publish, &f.secret).is_err());

        f.publish("1.0.0", None).unwrap();
        let pointer = f.dir.join("store/channels/stable.json");
        let text = std::fs::read_to_string(&pointer).unwrap();
        std::fs::write(&pointer, text.replace("1.0.0", "9.0.0")).unwrap();
        assert!(f.releases().channels().is_err());
    }

    #[test]
    fn publishes_private_builds_beside_public_ones() {
        let f = Fixture::new("private");
        let releases = f.releases();
        f.publish("1.0.0", None).unwrap();
        let first = f.publish_private("1.1.0-rc.1", "testers", "secret build").unwrap();
        let build = first.build.clone().expect("the testers channel is private");
        assert_eq!(f.on("testers"), "1.1.0-rc.1");
        assert_eq!(
            f.publish_private("1.1.0-rc.1", "testers", "secret build").unwrap().build,
            first.build
        );
        assert!(f.publish_private("1.1.0-rc.1", "testers", "other build").is_err());

        let keys = f.storage.list("").unwrap();
        for key in keys.iter().filter(|k| k.starts_with("private/")) {
            assert!(!key.contains("1.1.0") && !key.contains("AppImage"), "{key}");
        }
        let manifest = releases.find(&build).unwrap();
        let file = &manifest.files["app-linux-x86_64.AppImage"];
        let stored = std::fs::read(f.dir.join("store").join(&file.encrypted.as_ref().unwrap().path)).unwrap();
        assert!(!String::from_utf8_lossy(&stored).contains("secret build"));
        assert_eq!(releases.find("1.1.0-rc.1").unwrap(), manifest);

        assert!(releases.promote(&build, STABLE, false, &f.secret).is_err());
        releases.promote(&build, "canary", false, &f.secret).unwrap();
        let no_secret = Publish {
            private: true,
            ..Publish::new("1.2.0", &[])
        };
        assert!(releases.publish(&no_secret, &f.secret).is_err());

        let status = releases.status().unwrap();
        assert!(status.contains(&format!("1.1.0-rc.1 (private {build})")), "{status}");

        f.publish("1.1.0", Some(STABLE)).unwrap();
        let moved = releases.revoke("1.1.0-rc.1", &f.secret).unwrap();
        assert_eq!(moved.len(), 2);
        assert_eq!(f.on("testers"), "1.0.0");
        assert_eq!(f.on("canary"), "1.0.0");
        assert_eq!(f.on(STABLE), "1.1.0");
        assert!(f.publish_private("1.1.0", "testers", "late").is_err());
    }
}
