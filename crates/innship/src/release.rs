use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Mutex, mpsc},
};

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use innship_core::{
    COSIG, ChunkList, Encrypted, FileEntry, Freshness, Hashing, INDEX, Index, KeyRotation, Listed, MANIFEST, Manifest, PublicKey, Revoked,
    RotationFile, SCHEMA, SIG, STABLE, SecretKey, Trusted, Version, channel_key,
    chunks::{self, Chunk, Chunker, chunk_key},
    content::{self, Encryptor, NONCE_PREFIX},
    cosign_context, fallback, file_key, private_dir, rotation_context, rotation_key, sha256_hex, valid_build_id, valid_channel,
    valid_file_name, valid_key,
};

use crate::{
    storage::{Body, IMMUTABLE, POINTER, Storage, content_type},
    ui,
};

/// Channels that moved, and the release each moved to.
type Moved = Vec<(String, Version)>;

const CHUNK_UPLOADS: usize = 8;

/// Everything needed to read and write a project's releases.
pub struct Releases<'a> {
    pub name: &'a str,
    pub context: &'a [u8],
    pub public: &'a PublicKey,
    pub storage: &'a Storage,
    /// For each channel, the channels whose releases it takes too, such as beta taking stable's.
    pub includes: BTreeMap<String, Vec<String>>,
    /// How long pointers and the index stay trustworthy, in seconds.
    pub lifetime: Option<u64>,
    /// While re-signing after a key rotation: the manifests it kept and their SHA-256. These are trusted by hash
    /// instead of signature, every other manifest is treated as missing, and pointers and the index are read unsigned
    /// so they can be rebuilt from the kept releases.
    pub kept: Option<&'a BTreeMap<String, String>>,
}

/// Where rotations wait for CI's co-signature before they're written under keys/.
pub const DRAFTS: &str = "drafts";

/// The storage key of the draft of the rotation to `epoch`.
pub fn draft_key(epoch: u64) -> String {
    format!("{DRAFTS}/{}", rotation_key(epoch))
}

/// The key rotations in storage, as a client walking them finds them.
pub struct Rotations {
    /// The rotations that took effect, oldest first.
    pub valid: Vec<KeyRotation>,
    /// A rotation signed with only the backup key, still waiting to take effect.
    pub pending: Option<KeyRotation>,
    /// Rotations signed with only the backup key that a later one replaced before they took effect.
    pub overridden: Vec<u64>,
    /// Epochs taken by files the backup key didn't sign.
    pub skipped: Vec<u64>,
    /// The epoch the next rotation goes at: the first one without a file, since clients stop walking there.
    pub next: u64,
    /// The signing and backup keys the rotations that took effect settled on.
    pub trusted: Trusted,
    /// When each rotation file was uploaded, by epoch, where storage says.
    pub uploaded: BTreeMap<u64, u64>,
    /// How long a rotation signed with only the backup key waits.
    pub wait: u64,
}

impl Rotations {
    /// The key releases should be signed with now: the one a pending rotation moves to, or else the trusted one.
    pub fn target(&self) -> Result<PublicKey> {
        match &self.pending {
            Some(pending) => Ok(PublicKey::parse(&pending.key)?),
            None => Ok(self.trusted.key.clone()),
        }
    }

    /// The epoch releases are signed for now, counting a pending rotation.
    pub fn target_epoch(&self) -> u64 {
        self.pending.as_ref().map_or(self.trusted.epoch, |p| p.epoch)
    }

    /// When the pending rotation takes effect, in Unix seconds.
    pub fn takes_effect(&self) -> Option<u64> {
        let pending = self.pending.as_ref()?;
        Some(self.uploaded_at(pending) + self.wait)
    }

    fn uploaded_at(&self, rotation: &KeyRotation) -> u64 {
        self.uploaded.get(&rotation.epoch).copied().unwrap_or(rotation.issued)
    }

    /// Every signing key the project has had, oldest first, counting a pending rotation.
    pub fn keys(&self, first: &PublicKey) -> Result<Vec<PublicKey>> {
        let mut keys = vec![first.clone()];
        for rotation in self.valid.iter().chain(&self.pending) {
            let key = PublicKey::parse(&rotation.key)?;
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        Ok(keys)
    }

    /// The newest rotation that moved to a new signing key, which `innship resign` re-signs for, counting a pending
    /// one.
    pub fn last_key_change(&self, first: &PublicKey) -> Option<&KeyRotation> {
        let mut previous = first.encode();
        let mut last = None;
        for rotation in self.valid.iter().chain(&self.pending) {
            if rotation.key != previous {
                last = Some(rotation);
            }
            previous = rotation.key.clone();
        }
        last
    }
}

/// One file as fetched: its bytes, and when it was uploaded where that's known.
pub type Fetched = Option<(Vec<u8>, Option<u64>)>;

/// Walks a project's rotations from `start`, reading each file with `fetch` until one is missing. A rotation signed
/// with only the backup key takes effect once `wait` seconds have passed since it was uploaded.
pub fn walk_rotations(
    name: &str,
    context: &[u8],
    start: Trusted,
    wait: u64,
    mut fetch: impl FnMut(&str) -> Result<Fetched>,
) -> Result<Rotations> {
    let mut files = Vec::new();
    let mut uploaded = BTreeMap::new();
    let mut epoch = start.epoch + 1;
    while let Some((bytes, modified)) = fetch(&rotation_key(epoch))? {
        let signature = fetch(&format!("{}{SIG}", rotation_key(epoch)))?.map(|f| f.0).unwrap_or_default();
        let cosignature = fetch(&format!("{}{COSIG}", rotation_key(epoch)))?.map(|f| f.0);
        if let Some(modified) = modified {
            uploaded.insert(epoch, modified);
        }
        files.push(RotationFile {
            epoch,
            bytes,
            signature,
            cosignature,
        });
        epoch += 1;
    }
    let now = now();
    let chain = start.walk(name, context, &files, |rotation| {
        let at = uploaded.get(&rotation.epoch).copied().unwrap_or(rotation.issued);
        now >= at.saturating_add(wait)
    });
    Ok(Rotations {
        next: chain.next(&files),
        valid: chain.followed,
        pending: chain.pending,
        overridden: chain.overridden,
        skipped: chain.skipped,
        trusted: chain.trusted,
        uploaded,
        wait,
    })
}

/// Reads every key rotation in storage, starting from the project's first signing and backup keys.
pub fn rotations(storage: &Storage, name: &str, context: &[u8], first: &PublicKey, backup: &PublicKey, wait: u64) -> Result<Rotations> {
    let start = Trusted {
        key: first.clone(),
        backup: backup.clone(),
        epoch: 0,
    };
    let dated: BTreeMap<String, Option<u64>> = storage.list_dated(innship_core::KEYS)?.into_iter().collect();
    walk_rotations(name, context, start, wait, |key| {
        Ok(storage.get(key)?.map(|bytes| (bytes, dated.get(key).copied().flatten())))
    })
}

/// A rotation ready to sign, and the releases it leaves out with why.
pub struct RotationPlan {
    pub rotation: KeyRotation,
    pub dropped: Vec<(String, &'static str)>,
}

/// What [`Releases::resign`] did.
pub struct Resigned {
    pub releases: usize,
    pub revoked: Vec<Version>,
    pub moved: Vec<(String, Version)>,
    /// Channels left with no kept release to move to. Their old pointers stay, and clients refuse them.
    pub stranded: Vec<String>,
}

pub struct Publish<'a> {
    pub version: &'a str,
    pub channel: Option<&'a str>,
    pub files: &'a [PathBuf],
    /// Publishes another release's files under this version instead of `files`.
    pub from: Option<&'a str>,
    pub requires: BTreeMap<String, String>,
    pub meta: BTreeMap<String, serde_json::Value>,
    pub required: Vec<&'a str>,
    /// Name patterns of files to store as chunks.
    pub chunked: Vec<&'a str>,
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
            from: None,
            requires: BTreeMap::new(),
            meta: BTreeMap::new(),
            required: Vec::new(),
            chunked: Vec::new(),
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

/// The channels and index as they are, changed in memory and then written back together.
struct State {
    channels: BTreeMap<String, Manifest>,
    index: Index,
    revoked: Revoked,
    changed: Vec<String>,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn random_id() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    // Keeps the id from starting with "-", which commands would take as an option.
    bytes[0] &= 0x7f;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

impl Releases<'_> {
    fn read_signed(&self, key: &str) -> Result<Option<Manifest>> {
        let Some(bytes) = self.read_verified(key)? else {
            return Ok(None);
        };
        let manifest = Manifest::parse(&bytes)
            .map_err(anyhow::Error::msg)
            .with_context(|| key.to_owned())?;
        if manifest.name != self.name {
            bail!("{key} is for {}, not {}", manifest.name, self.name);
        }
        Ok(Some(manifest))
    }

    fn read_verified(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let Some(bytes) = self.storage.get(key)? else {
            return Ok(None);
        };
        if let Some(kept) = self.kept {
            if !key.ends_with(&format!("/{MANIFEST}")) {
                return Ok(Some(bytes));
            }
            return Ok(kept.get(key).filter(|sha| **sha == sha256_hex(&bytes)).map(|_| bytes));
        }
        let signature = self
            .storage
            .get(&format!("{key}{SIG}"))?
            .with_context(|| format!("{key} has no signature"))?;
        if !self.public.verify(self.context, &bytes, &signature) {
            bail!("{key} isn't signed with the project's current key; after a key rotation, run innship resign first");
        }
        Ok(Some(bytes))
    }

    fn read_index(&self) -> Result<Option<Index>> {
        let Some(bytes) = self.read_verified(INDEX)? else {
            return Ok(None);
        };
        let index = Index::parse(&bytes).map_err(anyhow::Error::msg)?;
        if index.name != self.name {
            bail!("{INDEX} is for {}, not {}", index.name, self.name);
        }
        Ok(Some(index))
    }

    /// The SHA-256 of every AppImage in a public release that isn't revoked.
    pub fn app_images(&self) -> Result<Vec<String>> {
        let index = self.read_index()?.with_context(|| format!("there's no {INDEX} yet"))?;
        let revoked = index.revocations();
        Ok(index
            .releases
            .iter()
            .filter(|listed| listed.release.parsed_version().is_ok_and(|v| !revoked.contains(&v)))
            .flat_map(|listed| &listed.release.files)
            .filter(|(name, _)| name.ends_with(".AppImage"))
            .map(|(_, file)| file.sha256.clone())
            .collect())
    }

    fn write_bytes(&self, key: &str, json: &[u8], secret: &SecretKey, cache: &str) -> Result<Vec<u8>> {
        let signature = secret.sign(self.context, json);
        self.storage
            .put(&format!("{key}{SIG}"), Body::Bytes(&signature), "application/octet-stream", cache)?;
        self.storage.put(key, Body::Bytes(json), "application/json", cache)?;
        Ok(signature)
    }

    fn freshness(&self) -> Freshness {
        Freshness::new(now(), self.lifetime)
    }

    /// The channels, the index and every revocation they carry. Projects published before the index existed get one
    /// built from their releases and channels.
    fn state(&self) -> Result<State> {
        let channels = self.channels()?;
        let index = match self.read_index() {
            Err(_) if self.kept.is_some() => None,
            index => index?,
        };
        let index = match index {
            Some(index) => index,
            None => {
                let mut index = Index::new(self.name);
                for entry in self.entries()?.into_iter().filter(|e| e.build.is_none()) {
                    if let Some(release) = self.read_signed(&entry.key())? {
                        let listed = innship_core::Listed {
                            release: release.release(),
                            channels: Vec::new(),
                        };
                        index.releases.insert(0, listed);
                    }
                }
                for (channel, pointer) in &channels {
                    if !pointer.is_private() {
                        index.record(pointer, channel);
                    }
                }
                index
            }
        };
        let mut revoked = index.revocations();
        for pointer in channels.values() {
            revoked.merge(&pointer.revocations());
        }
        Ok(State {
            channels,
            index,
            revoked,
            changed: Vec::new(),
        })
    }

    /// Points `channel` at `release` in `state`, and every channel that includes it and is behind.
    fn point_in(&self, state: &mut State, channel: &str, release: &Manifest) {
        let version = release.parsed_version().ok();
        state
            .channels
            .insert(channel.into(), release.for_channel(channel, &state.revoked, Freshness::default()));
        if !release.is_private() {
            state.index.record(release, channel);
        } else {
            state.index.channels.remove(channel);
        }
        if !state.changed.iter().any(|c| c == channel) {
            state.changed.push(channel.into());
        }
        if release.is_private() {
            return;
        }
        let behind: Vec<String> = self
            .includes
            .iter()
            .filter(|(including, included)| *including != channel && included.iter().any(|c| c == channel))
            .filter(|(including, _)| {
                let on = state.channels.get(*including).and_then(|on| on.parsed_version().ok());
                on.is_none_or(|on| version.as_ref().is_some_and(|new| on < *new) || state.revoked.contains(&on))
            })
            .map(|(including, _)| including.clone())
            .collect();
        for including in behind {
            self.point_in(state, &including, release);
        }
    }

    /// Writes the changed pointers, then the index, all re-signed now.
    fn save(&self, state: &mut State, secret: &SecretKey) -> Result<()> {
        let freshness = self.freshness();
        for channel in &state.changed {
            let pointer = state.channels[channel].for_channel(channel, &state.revoked, freshness);
            self.write_bytes(&channel_key(channel), &pointer.to_json(), secret, POINTER)?;
        }
        state.index.set_revocations(&state.revoked);
        state.index.freshness = freshness;
        self.write_bytes(INDEX, &state.index.to_json(), secret, POINTER)?;
        state.changed.clear();
        Ok(())
    }

    fn write_signed(&self, key: &str, manifest: &Manifest, secret: &SecretKey, cache: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let json = manifest.to_json();
        let signature = secret.sign(self.context, &json);
        self.storage
            .put(&format!("{key}{SIG}"), Body::Bytes(&signature), "application/octet-stream", POINTER)?;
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
            if self.kept.is_some_and(|kept| !kept.contains_key(&key)) {
                continue;
            }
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
            let pointer = match self.read_signed(&key) {
                Err(_) if self.kept.is_some() => continue,
                pointer => pointer?,
            };
            if let Some(manifest) = pointer {
                if manifest.channel.as_deref() != Some(channel) {
                    if self.kept.is_some() {
                        continue;
                    }
                    bail!("{key} is signed for channel {:?}", manifest.channel);
                }
                channels.insert(channel.to_owned(), manifest);
            }
        }
        Ok(channels)
    }

    fn check_move(&self, channel: &str, to: (&Version, bool), current: Option<&Manifest>, revoked: &Revoked, force: bool) -> Result<()> {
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
        for (name, version) in &publish.requires {
            if !valid_key(name) || Version::parse(version).is_none() {
                bail!("requires {name}={version} should name a lowercase word and a version like 1.2.3");
            }
        }
        if let Some(name) = publish.meta.keys().find(|name| !valid_key(name)) {
            bail!("meta names are lowercase words, not {name:?}");
        }
        let source = match publish.from {
            Some(_) if !publish.files.is_empty() => bail!("pass files or --from, not both"),
            Some(_) if private => bail!("--from republishes public releases only"),
            Some(from) => {
                let source = self.find(from)?;
                if source.is_private() {
                    bail!("{from} is a private build; --from republishes public releases only");
                }
                Some(source)
            }
            None => None,
        };
        let mut files = BTreeMap::new();
        let mut paths = BTreeMap::new();
        let copies = std::env::temp_dir().join(format!("innship-from-{}", random_id()?));
        if let Some(source) = &source {
            std::fs::create_dir_all(&copies)?;
            let from = source.parsed_version().map_err(anyhow::Error::msg)?;
            for (name, entry) in &source.files {
                if entry.chunks.is_some() {
                    files.insert(name.clone(), entry.clone());
                    continue;
                }
                let path = copies.join(name);
                self.storage.download(&file_key(&from, name), &path)?;
                let copied = hash(&path)?;
                if copied.sha256 != entry.sha256 || copied.size != entry.size {
                    bail!("{from}/{name} doesn't match its signed manifest");
                }
                paths.insert(name.clone(), path);
                files.insert(name.clone(), copied);
            }
        }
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
        let chunked: BTreeSet<String> = paths
            .keys()
            .filter(|name| publish.chunked.iter().any(|pattern| matches(pattern, name)))
            .cloned()
            .collect();
        if private && !chunked.is_empty() {
            bail!(
                "private builds can't have chunked files, and {} would be",
                chunked.iter().next().expect("one")
            );
        }
        let missing: Vec<_> = publish.required.iter().filter(|name| !files.contains_key(**name)).collect();
        if !missing.is_empty() {
            bail!("innship.toml's assets aren't all here: missing {missing:?}");
        }
        let mut state = self.state()?;
        if !private {
            self.reuse_deleted(&mut state, &version)?;
        }
        self.check_move(
            &channel,
            (&version, private),
            state.channels.get(&channel),
            &state.revoked,
            publish.force,
        )?;
        let mut manifest = Manifest::new(self.name, &version, files);
        if let Some(source) = &source {
            manifest.requires = source.requires.clone();
            manifest.meta = source.meta.clone();
        }
        manifest.requires.extend(publish.requires.clone());
        manifest.meta.extend(publish.meta.clone());

        let same = |existing: &Manifest| {
            existing.requires == manifest.requires
                && existing.meta == manifest.meta
                && existing.files.len() == manifest.files.len()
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
                ui::note(format!("{} is already published with these files", ui::em(&version)));
                let key = existing.manifest_key().map_err(anyhow::Error::msg)?;
                let json = self.storage.get(&key)?.context("the manifest vanished")?;
                let signature = self.storage.get(&format!("{key}{SIG}"))?.context("the signature vanished")?;
                manifest = existing;
                (key, json, signature)
            }
            Some(_) => bail!("{version} is already published with other files or details; versions can't change, so publish a new one"),
            None => {
                match content_secret {
                    Some(content_secret) => self.upload_private(&mut manifest, &paths, &content_secret)?,
                    None => {
                        let stored: HashSet<String> = match chunked.is_empty() {
                            true => HashSet::new(),
                            false => self.storage.list("chunks/")?.into_iter().collect(),
                        };
                        for (name, path) in &paths {
                            if chunked.contains(name) {
                                let (list, new, count) =
                                    ui::spin(format!("uploading {name} in chunks"), format!("uploaded {name}"), || {
                                        self.upload_chunks(path, &stored)
                                    })?;
                                ui::note(format!("{name} has {new} new chunks of {count}"));
                                manifest.files.get_mut(name).expect("every path has an entry").chunks = Some(list);
                                continue;
                            }
                            ui::spin(format!("uploading {name}"), format!("uploaded {name}"), || {
                                self.storage
                                    .put(&file_key(&version, name), Body::File(path), content_type(name), IMMUTABLE)
                            })?;
                        }
                    }
                }
                let key = manifest.manifest_key().map_err(anyhow::Error::msg)?;
                let (json, signature) = self.write_signed(&key, &manifest, secret, IMMUTABLE)?;
                (key, json, signature)
            }
        };
        let _ = std::fs::remove_dir_all(&copies);
        Ok(Published {
            version,
            build: manifest.build,
            channel,
            manifest: json,
            signature,
            key,
        })
    }

    /// Uploads the chunks of `path` that aren't in `stored` yet, then its chunk list. Returns the list, how many
    /// chunks were new and how many there are.
    fn upload_chunks(&self, path: &Path, stored: &HashSet<String>) -> Result<(ChunkList, usize, usize)> {
        let (sent, received) = mpsc::sync_channel::<(String, Vec<u8>)>(CHUNK_UPLOADS * 2);
        let received = Mutex::new(received);
        let mut list = Vec::new();
        let mut new = HashSet::new();
        std::thread::scope(|scope| -> Result<()> {
            let workers: Vec<_> = (0..CHUNK_UPLOADS)
                .map(|_| {
                    scope.spawn(|| -> Result<()> {
                        loop {
                            let next = received.lock().expect("the queue isn't poisoned").recv();
                            let Ok((key, data)) = next else { return Ok(()) };
                            self.storage.put(&key, Body::Bytes(&data), "application/octet-stream", IMMUTABLE)?;
                        }
                    })
                })
                .collect();
            let mut chunker = Chunker::new(File::open(path).with_context(|| format!("couldn't open {}", path.display()))?);
            while let Some((_, data)) = chunker.next_chunk()? {
                let chunk = Chunk::of(data);
                list.push(chunk);
                let key = chunk.key();
                if !stored.contains(&key) && new.insert(chunk.sha256) && sent.send((key, data.to_vec())).is_err() {
                    break;
                }
            }
            drop(sent);
            for worker in workers {
                worker.join().expect("upload threads don't panic")?;
            }
            Ok(())
        })?;
        let bytes = chunks::encode(&list);
        let sha256 = sha256_hex(&bytes);
        let key = chunk_key(&sha256);
        if !stored.contains(&key) {
            self.storage.put(&key, Body::Bytes(&bytes), "application/octet-stream", IMMUTABLE)?;
        }
        let list_entry = ChunkList {
            sha256,
            size: bytes.len() as u64,
        };
        Ok((list_entry, new.len(), list.len()))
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
                ui::spin(format!("uploading {name} encrypted"), format!("uploaded {name} encrypted"), || {
                    self.storage
                        .put(&stored, Body::File(&sealed), "application/octet-stream", IMMUTABLE)
                })?;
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
        let mut state = self.state()?;
        if !release.is_private() {
            self.reuse_deleted(&mut state, &published.version)?;
        }
        self.point_in(&mut state, &published.channel, &release);
        self.save(&mut state, secret)
    }

    /// Points `channel` at a published release, named by its version or private build id.
    pub fn promote(&self, id: &str, channel: &str, force: bool, secret: &SecretKey) -> Result<Version> {
        let release = self.find(id)?;
        let mut state = self.state()?;
        let version = release.parsed_version().map_err(anyhow::Error::msg)?;
        self.check_move(
            channel,
            (&version, release.is_private()),
            state.channels.get(channel),
            &state.revoked,
            force,
        )?;
        self.point_in(&mut state, channel, &release);
        self.save(&mut state, secret)?;
        Ok(version)
    }

    /// Re-signs every pointer and the index with a fresh signing time, so clients keep trusting them. Run it on a
    /// schedule well inside `lifetime`.
    pub fn refresh(&self, secret: &SecretKey) -> Result<usize> {
        let mut state = self.state()?;
        state.changed = state.channels.keys().cloned().collect();
        let count = state.changed.len();
        self.save(&mut state, secret)?;
        Ok(count)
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
        let mut state = self.state()?;
        if state.channels.is_empty() {
            bail!("there are no channels to carry the revocation");
        }
        state.revoked.add(version);
        Ok(self.move_off(&mut state, &entries, secret, &BTreeSet::new(), false)?.0)
    }

    /// Revokes a version if it isn't yet, then removes its public release and private builds from the index and
    /// storage. It stays revoked, so clients still move off it, until it's published again. Chunks stay, since other
    /// releases may share them. Returns the channels that moved and where to.
    pub fn delete(&self, id: &str, secret: &SecretKey) -> Result<Vec<(String, Version)>> {
        let version = Version::parse(id).with_context(|| format!("{id:?} isn't a version like 1.2.3"))?;
        let entries: Vec<Entry> = self.entries()?.into_iter().filter(|e| e.version == version).collect();
        if entries.is_empty() {
            bail!("{version} isn't published");
        }
        let moved = match self.state()?.revoked.contains(&version) {
            true => Vec::new(),
            false => self.revoke(id, secret)?,
        };
        let mut state = self.state()?;
        state
            .index
            .releases
            .retain(|listed| listed.release.parsed_version().ok().as_ref() != Some(&version));
        self.save(&mut state, secret)?;
        for entry in entries {
            let manifest = entry.key();
            let dir = manifest.strip_suffix(MANIFEST).expect("manifest keys end in its name");
            for key in self.storage.list(dir)?.iter().filter(|key| **key != manifest) {
                self.storage.delete(key)?;
            }
            // Last, so an interrupted delete can be run again
            self.storage.delete(&manifest)?;
        }
        Ok(moved)
    }

    /// Lifts the revocation of a deleted version, which is revoked but no longer in the index, on every channel.
    fn reuse_deleted(&self, state: &mut State, version: &Version) -> Result<()> {
        if !state.revoked.versions.contains(version)
            || state.index.get(version).is_some()
            || self.entries()?.iter().any(|e| e.version == *version && e.build.is_some())
        {
            return Ok(());
        }
        state.revoked.remove(version);
        state.changed = state.channels.keys().cloned().collect();
        Ok(())
    }

    /// Revokes every version below `floor` and moves each channel on one to the newest release it has carried that's
    /// at least `floor`.
    pub fn revoke_below(&self, floor: &str, secret: &SecretKey) -> Result<Vec<(String, Version)>> {
        let floor = Version::parse(floor).with_context(|| format!("{floor:?} isn't a version like 1.2.3"))?;
        let entries = self.entries()?;
        let mut state = self.state()?;
        if state.channels.is_empty() {
            bail!("there are no channels to carry the revocation");
        }
        state.revoked.raise_floor(floor);
        Ok(self.move_off(&mut state, &entries, secret, &BTreeSet::new(), false)?.0)
    }

    /// Moves every channel on a revoked release, or named in `stuck`, to the newest earlier one it can take. With
    /// `strand`, a channel with nowhere to go is dropped from the state instead of failing.
    fn move_off(
        &self,
        state: &mut State,
        entries: &[Entry],
        secret: &SecretKey,
        stuck: &BTreeSet<String>,
        strand: bool,
    ) -> Result<(Moved, Vec<String>)> {
        state.index.set_revocations(&state.revoked);
        let mut plan = Vec::new();
        let mut stranded = Vec::new();
        for (channel, pointer) in &state.channels {
            let on = pointer.parsed_version().map_err(anyhow::Error::msg)?;
            if !state.revoked.contains(&on) && !stuck.contains(channel) {
                plan.push((channel.clone(), pointer.clone()));
                continue;
            }
            let candidates: Vec<&Entry> = entries.iter().filter(|e| pointer.is_private() || e.build.is_none()).collect();
            let versions: Vec<Version> = candidates.iter().map(|e| e.version.clone()).collect();
            let target = match fallback(channel, &on, &versions, &state.revoked) {
                Some(target) => Some(target.clone()),
                None => state
                    .index
                    .pick(channel, None, |_| true)
                    .and_then(|release| release.parsed_version().ok()),
            };
            let target = match target {
                Some(target) => target,
                None if strand => {
                    stranded.push(channel.clone());
                    continue;
                }
                None => bail!("{channel} has no release to fall back to; publish a fixed one first"),
            };
            let entry = candidates
                .iter()
                .filter(|e| e.version == target)
                .max_by_key(|e| e.build.is_none())
                .with_context(|| format!("{target} vanished"))?;
            let release = self.read_signed(&entry.key())?.with_context(|| format!("{target} vanished"))?;
            plan.push((channel.clone(), release));
        }
        let mut moved = Vec::new();
        for (channel, release) in plan {
            let target = release.parsed_version().map_err(anyhow::Error::msg)?;
            let before = &state.channels[&channel];
            if before.version != release.version || before.build != release.build {
                moved.push((channel.clone(), target));
            }
            state.channels.insert(channel.clone(), release.clone());
            if !release.is_private() {
                state.index.record(&release, &channel);
            }
            state.changed.push(channel);
        }
        for channel in &stranded {
            state.channels.remove(channel);
            state.index.channels.remove(channel);
        }
        self.save(state, secret)?;
        Ok((moved, stranded))
    }

    /// Plans the rotation to `to` at `epoch`. It keeps every release manifest signed with one of the project's
    /// `trusted` keys, except those uploaded at or after `since`, which a leaked key may have published.
    pub fn plan_rotation(&self, to: &PublicKey, epoch: u64, trusted: &[PublicKey], since: Option<u64>) -> Result<RotationPlan> {
        self.plan_rotation_with(to, epoch, trusted, since, None)
    }

    /// Like [`Self::plan_rotation`], also moving to a new backup key when `backup` is given.
    pub fn plan_rotation_with(
        &self,
        to: &PublicKey,
        epoch: u64,
        trusted: &[PublicKey],
        since: Option<u64>,
        backup: Option<&PublicKey>,
    ) -> Result<RotationPlan> {
        let mut releases = BTreeMap::new();
        let mut dropped = Vec::new();
        for (key, modified) in self.storage.list_dated("")? {
            let Some(dir) = key.strip_suffix(&format!("/{MANIFEST}")) else {
                continue;
            };
            let release = match dir.strip_prefix("private/") {
                Some(build) => valid_build_id(build),
                None => !dir.contains('/') && Version::parse(dir).is_some(),
            };
            if !release {
                continue;
            }
            if let Some(since) = since {
                match modified {
                    None => {
                        dropped.push((key, "has no upload time"));
                        continue;
                    }
                    Some(modified) if modified >= since => {
                        dropped.push((key, "was uploaded after the cutoff"));
                        continue;
                    }
                    _ => {}
                }
            }
            let bytes = self.storage.get(&key)?.unwrap_or_default();
            let signature = self.storage.get(&format!("{key}{SIG}"))?.unwrap_or_default();
            if !trusted.iter().any(|public| public.verify(self.context, &bytes, &signature)) {
                dropped.push((key, "isn't signed with any of the project's keys"));
                continue;
            }
            if Manifest::parse(&bytes).map_or(true, |manifest| manifest.name != self.name) {
                dropped.push((key, "isn't a release of this project"));
                continue;
            }
            releases.insert(key, sha256_hex(&bytes));
        }
        Ok(RotationPlan {
            rotation: KeyRotation {
                schema: SCHEMA,
                name: self.name.into(),
                epoch,
                key: to.encode(),
                issued: now(),
                releases,
                backup: backup.map(PublicKey::encode),
            },
            dropped,
        })
    }

    /// Signs the rotation with the backup key and writes it under drafts/ for CI to co-sign, returning its bytes.
    pub fn stage_rotation(&self, rotation: &KeyRotation, backup: &SecretKey) -> Result<Vec<u8>> {
        let key = draft_key(rotation.epoch);
        let json = rotation.to_json();
        let signature = backup.sign(&rotation_context(self.context), &json);
        self.storage.delete(&format!("{key}{COSIG}"))?;
        self.storage
            .put(&format!("{key}{SIG}"), Body::Bytes(&signature), "application/octet-stream", POINTER)?;
        self.storage.put(&key, Body::Bytes(&json), "application/json", POINTER)?;
        Ok(json)
    }

    /// CI's half of a rotation both keys sign: co-signs the draft at `rotations.next` with `secret`, the trusted
    /// signing key, once it's sure the trusted backup key signed it for this project and epoch.
    pub fn cosign(&self, rotations: &Rotations, secret: &SecretKey) -> Result<KeyRotation> {
        if secret.public() != rotations.trusted.key {
            bail!(
                "INNSHIP_SIGNING_KEY isn't the key rotations settled on at epoch {}, so it can't co-sign",
                rotations.trusted.epoch
            );
        }
        let key = draft_key(rotations.next);
        let bytes = self
            .storage
            .get(&key)?
            .with_context(|| format!("there's no draft rotation at {key}"))?;
        let signature = self.storage.get(&format!("{key}{SIG}"))?.unwrap_or_default();
        let file = RotationFile {
            epoch: rotations.next,
            bytes,
            signature,
            cosignature: None,
        };
        let (rotation, _) = rotations
            .trusted
            .check(self.name, self.context, &file)
            .with_context(|| format!("{key} isn't a rotation of {} signed with its backup key", self.name))?;
        let cosignature = secret.sign(&cosign_context(self.context), &file.bytes);
        self.storage.put(
            &format!("{key}{COSIG}"),
            Body::Bytes(&cosignature),
            "application/octet-stream",
            POINTER,
        )?;
        Ok(rotation)
    }

    /// CI's co-signature on the draft `json` at `epoch`, if it has made a good one with `key`.
    pub fn cosignature(&self, epoch: u64, json: &[u8], key: &PublicKey) -> Result<Option<Vec<u8>>> {
        let Some(cosignature) = self.storage.get(&format!("{}{COSIG}", draft_key(epoch)))? else {
            return Ok(None);
        };
        Ok(key.verify(&cosign_context(self.context), json, &cosignature).then_some(cosignature))
    }

    /// Removes a draft once its rotation is written.
    pub fn clear_draft(&self, epoch: u64) -> Result<()> {
        let key = draft_key(epoch);
        for key in [format!("{key}{COSIG}"), format!("{key}{SIG}"), key] {
            self.storage.delete(&key)?;
        }
        Ok(())
    }

    /// Signs the rotation with the backup key and writes it, with CI's co-signature when it has one. Rotations never
    /// change once written.
    pub fn write_rotation(&self, rotation: &KeyRotation, backup: &SecretKey, cosignature: Option<&[u8]>) -> Result<()> {
        let key = rotation_key(rotation.epoch);
        if self.storage.get(&key)?.is_some() {
            bail!("{key} already exists; run innship rotate again");
        }
        let json = rotation.to_json();
        let signature = backup.sign(&rotation_context(self.context), &json);
        if let Some(cosignature) = cosignature {
            self.storage.put(
                &format!("{key}{COSIG}"),
                Body::Bytes(cosignature),
                "application/octet-stream",
                IMMUTABLE,
            )?;
        }
        self.storage.put(
            &format!("{key}{SIG}"),
            Body::Bytes(&signature),
            "application/octet-stream",
            IMMUTABLE,
        )?;
        self.storage.put(&key, Body::Bytes(&json), "application/json", IMMUTABLE)
    }

    /// Re-signs every release `rotation` kept with `secret`, the key it moved to, then rewrites the channels and the
    /// index from them. Public versions it dropped are revoked, and channels on a dropped release move back to the
    /// newest kept one. `self.kept` must be the rotation's releases.
    pub fn resign(&self, rotation: &KeyRotation, secret: &SecretKey) -> Result<Resigned> {
        if self.kept != Some(&rotation.releases) {
            bail!("re-signing needs the rotation's releases");
        }
        if secret.public().encode() != rotation.key {
            bail!("the signing key isn't the one rotation {} moved to", rotation.epoch);
        }
        if let (Some(index), Some(signature)) = (self.storage.get(INDEX)?, self.storage.get(&format!("{INDEX}{SIG}"))?)
            && self.public.verify(self.context, &index, &signature)
        {
            bail!("the releases are already signed with the key rotation {} moved to", rotation.epoch);
        }
        for key in rotation.releases.keys() {
            let bytes = self
                .read_verified(key)?
                .with_context(|| format!("{key} is missing or changed since the rotation"))?;
            let signature = secret.sign(self.context, &bytes);
            self.storage
                .put(&format!("{key}{SIG}"), Body::Bytes(&signature), "application/octet-stream", POINTER)?;
        }
        let entries = self.entries()?;
        let mut kept = BTreeMap::new();
        for entry in &entries {
            let release = self.read_signed(&entry.key())?.context("a kept release vanished")?;
            kept.insert(entry.clone(), release);
        }
        let mut state = self.state()?;
        let mut revoked = Vec::new();
        for key in self.storage.list("")? {
            let Some(version) = key.strip_suffix(&format!("/{MANIFEST}")).and_then(Version::parse) else {
                continue;
            };
            if !rotation.releases.contains_key(&key) && !state.revoked.contains(&version) {
                state.revoked.add(version.clone());
                revoked.push(version);
            }
        }
        let mut stuck = BTreeSet::new();
        for (channel, pointer) in state.channels.iter_mut() {
            let release = pointer.parsed_version().ok().and_then(|version| {
                let entry = Entry {
                    version,
                    build: pointer.build.clone(),
                };
                kept.get(&entry)
            });
            match release {
                Some(release) => *pointer = release.for_channel(channel, &state.revoked, Freshness::default()),
                None => {
                    stuck.insert(channel.clone());
                }
            }
        }
        let public: BTreeMap<&Version, &Manifest> = kept
            .iter()
            .filter(|(e, _)| e.build.is_none())
            .map(|(e, m)| (&e.version, m))
            .collect();
        let listed: BTreeMap<Version, Vec<String>> = state
            .index
            .releases
            .iter()
            .filter_map(|l| Some((l.release.parsed_version().ok()?, l.channels.clone())))
            .collect();
        state.index.releases = public
            .iter()
            .rev()
            .map(|(version, release)| Listed {
                release: release.release(),
                channels: listed.get(*version).cloned().unwrap_or_default(),
            })
            .collect();
        state.index.channels.clear();
        let (moved, stranded) = self.move_off(&mut state, &entries, secret, &stuck, true)?;
        Ok(Resigned {
            releases: rotation.releases.len(),
            revoked,
            moved,
            stranded,
        })
    }

    /// A summary of the channels and releases.
    pub fn status(&self) -> Result<String> {
        let state = self.state()?;
        let (channels, revoked) = (&state.channels, &state.revoked);
        let describe = |version: &str, build: &Option<String>| match build {
            Some(build) => format!("{version} (private {build})"),
            None => version.to_owned(),
        };
        let mut out = format!("{}\n", ui::bold("channels"));
        if channels.is_empty() {
            out.push_str(&format!("  {}\n", ui::dim("(none)")));
        }
        for (channel, pointer) in channels {
            out.push_str(&format!(
                "  {} {}\n",
                ui::em(format!("{channel:<12}")),
                describe(&pointer.version, &pointer.build)
            ));
        }
        if let Some(below) = &revoked.below {
            out.push_str(&format!("{}\n", ui::red(format!("everything below {below} is revoked"))));
        }
        out.push_str(&format!("{}\n", ui::bold("versions")));
        let entries = self.entries()?;
        if entries.is_empty() {
            out.push_str(&format!("  {}\n", ui::dim("(none)")));
        }
        for entry in entries.iter().rev() {
            let mut tags: Vec<String> = channels
                .iter()
                .filter(|(_, p)| Version::parse(&p.version).as_ref() == Some(&entry.version) && p.build == entry.build)
                .map(|(c, _)| ui::em(c).to_string())
                .collect();
            if revoked.contains(&entry.version) {
                tags.push(ui::red("revoked").to_string());
            }
            let version = describe(&entry.version.to_string(), &entry.build);
            match tags.is_empty() {
                true => out.push_str(&format!("  {version}\n")),
                false => out.push_str(&format!("  {version:<24} {}\n", tags.join(", "))),
            }
        }
        Ok(out)
    }
}

/// Whether `name` matches `pattern`, where `*` matches any run of characters.
pub fn matches(pattern: &str, name: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = name.strip_prefix(first) else { return false };
    let parts: Vec<&str> = parts.collect();
    let Some((last, middle)) = parts.split_last() else {
        return rest.is_empty();
    };
    for part in middle {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.len() >= last.len() && rest.ends_with(last)
}

pub fn hash(path: &Path) -> Result<FileEntry> {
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

    fn plain(text: String) -> String {
        anstream::adapter::strip_str(&text).to_string()
    }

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
                includes: BTreeMap::from([("beta".to_owned(), vec![STABLE.to_owned()])]),
                lifetime: Some(3600),
                kept: None,
            }
        }

        fn index(&self) -> Index {
            Index::parse(&std::fs::read(self.dir.join("store").join(INDEX)).unwrap()).unwrap()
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
    fn ids_never_look_like_options() {
        for _ in 0..2000 {
            let id = random_id().unwrap();
            assert!(valid_build_id(&id) && id.starts_with(|c: char| c.is_ascii_alphanumeric()), "{id}");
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

        let status = plain(releases.status().unwrap());
        assert!(status.contains("1.1.0                    revoked"), "{status}");
        assert!(status.contains("1.0.0                    beta, stable"), "{status}");

        let index = f.index();
        assert_eq!(index.revoked, ["1.1.0", "1.2.0-beta.1"]);
        assert_eq!(index.channels[STABLE], "1.0.0");
        assert_eq!(index.get(&Version::parse("1.0.0").unwrap()).unwrap().channels, ["beta", STABLE]);
        assert!(index.freshness.expires.unwrap() > index.freshness.issued.unwrap());
    }

    #[test]
    fn deletes_a_version_so_it_can_be_published_again() {
        let f = Fixture::new("delete");
        let releases = f.releases();
        let version = Version::parse("1.1.0-beta.2").unwrap();
        f.publish("1.0.0", None).unwrap();
        f.publish("1.1.0-beta.1", None).unwrap();
        f.publish("1.1.0-beta.2", None).unwrap();
        releases.promote("1.1.0-beta.1", "canary", false, &f.secret).unwrap();
        let republish = |contents: &str| {
            let file = f.dir.join("dist").join("app-linux-x86_64.AppImage");
            std::fs::write(&file, contents).unwrap();
            let files = [file];
            let published = releases.publish(&Publish::new("1.1.0-beta.2", &files), &f.secret)?;
            releases.finish(&published, &f.secret)
        };

        releases.revoke("1.1.0-beta.2", &f.secret).unwrap();
        assert!(republish("new").is_err());
        assert!(releases.delete("1.1.0-beta.2", &f.secret).unwrap().is_empty());
        assert!(f.storage.list("1.1.0-beta.2/").unwrap().is_empty());
        assert!(!f.storage.list("1.1.0-beta.1/").unwrap().is_empty());
        assert!(f.index().get(&version).is_none());
        for pointer in releases.channels().unwrap().values() {
            assert_eq!(pointer.revoked, ["1.1.0-beta.2"]);
        }
        assert!(releases.delete("1.1.0-beta.2", &f.secret).is_err());

        republish("new").unwrap();
        assert_eq!(f.on("beta"), "1.1.0-beta.2");
        assert!(f.index().revoked.is_empty());
        for pointer in releases.channels().unwrap().values() {
            assert!(pointer.revoked.is_empty());
        }
        let listed = f.index().get(&version).unwrap().release.clone();
        assert_eq!(listed.files["app-linux-x86_64.AppImage"].sha256, sha256_hex(b"new"));

        let moved = releases.delete("1.1.0-beta.2", &f.secret).unwrap();
        assert_eq!(moved, [("beta".to_owned(), Version::parse("1.1.0-beta.1").unwrap())]);
        assert!(releases.delete("1.0.0", &f.secret).is_err());
        assert_eq!(f.on(STABLE), "1.0.0");
    }

    #[test]
    fn finds_app_images_that_arent_revoked() {
        let fixture = Fixture::new("app-images");
        fixture.publish("1.0.0", None).unwrap();
        fixture.publish("1.1.0", None).unwrap();
        fixture.publish_private("2.0.0", "testers", "secret").unwrap();
        fixture.releases().revoke("1.0.0", &fixture.secret).unwrap();
        assert_eq!(fixture.releases().app_images().unwrap(), [sha256_hex(b"1.1.0")]);
    }

    #[test]
    fn beta_takes_newer_stable_releases() {
        let f = Fixture::new("includes");
        f.publish("1.0.0", None).unwrap();
        assert_eq!(f.on("beta"), "1.0.0");
        f.publish("1.1.0-beta.1", None).unwrap();
        f.publish("1.0.1", None).unwrap();
        assert_eq!(f.on("beta"), "1.1.0-beta.1");
        f.publish("1.1.0", None).unwrap();
        assert_eq!(f.on("beta"), "1.1.0");
        assert_eq!(f.on(STABLE), "1.1.0");
    }

    #[test]
    fn stores_matching_files_as_shared_chunks() {
        let f = Fixture::new("chunks");
        let releases = f.releases();
        let mut state = 11u64;
        let base: Vec<u8> = (0..(6 << 20))
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        let layer = f.dir.join("dist/base.squashfs");
        let other = f.dir.join("dist/notes.txt");
        std::fs::write(&other, "notes").unwrap();
        let publish = |version: &str, contents: &[u8]| {
            std::fs::write(&layer, contents).unwrap();
            let files = [layer.clone(), other.clone()];
            let published = releases
                .publish(
                    &Publish {
                        chunked: vec!["*.squashfs"],
                        ..Publish::new(version, &files)
                    },
                    &f.secret,
                )
                .unwrap();
            releases.finish(&published, &f.secret).unwrap();
            releases.find(version).unwrap()
        };
        let chunk_files = || std::fs::read_dir(f.dir.join("store/chunks")).unwrap().count();
        let rebuild = |release: &Manifest| {
            let list = release.files["base.squashfs"].chunks.clone().unwrap();
            let list = chunks::decode(&std::fs::read(f.dir.join("store").join(chunk_key(&list.sha256))).unwrap()).unwrap();
            list.iter()
                .flat_map(|chunk| std::fs::read(f.dir.join("store").join(chunk.key())).unwrap())
                .collect::<Vec<u8>>()
        };

        let first = publish("1.0.0", &base);
        assert!(first.files["notes.txt"].chunks.is_none());
        assert!(!f.dir.join("store/1.0.0/base.squashfs").exists());
        assert!(f.dir.join("store/1.0.0/notes.txt").exists());
        assert_eq!(rebuild(&first), base);
        let before = chunk_files();

        let mut changed = base[..3 << 20].to_vec();
        changed.extend_from_slice(b"a new package");
        changed.extend_from_slice(&base[3 << 20..]);
        let second = publish("1.1.0", &changed);
        assert_eq!(rebuild(&second), changed);
        assert!(chunk_files() - before <= 4, "{} new chunk files", chunk_files() - before);
        assert_eq!(Manifest::parse(&second.to_json()).unwrap(), second);

        let promoted = Publish {
            from: Some("1.1.0"),
            ..Publish::new("1.2.0", &[])
        };
        let published = releases.publish(&promoted, &f.secret).unwrap();
        releases.finish(&published, &f.secret).unwrap();
        assert_eq!(releases.find("1.2.0").unwrap().files, second.files);

        std::fs::write(&layer, &base).unwrap();
        let files = [layer.clone()];
        let private = Publish {
            chunked: vec!["*.squashfs"],
            private: true,
            content_secret: Some([3; 32]),
            ..Publish::new("1.3.0", &files)
        };
        assert!(releases.publish(&private, &f.secret).is_err());
    }

    #[test]
    fn matches_name_patterns() {
        assert!(matches("*.squashfs", "base.squashfs"));
        assert!(matches("innos-*-amd64.*", "innos-base-amd64.squashfs"));
        assert!(matches("exact.iso", "exact.iso"));
        assert!(!matches("exact.iso", "exact.iso2"));
        assert!(!matches("*.squashfs", "base.squashfs.sig"));
        assert!(!matches("a*a", "a"));
        assert!(matches("*", "anything"));
    }

    #[test]
    fn republishes_a_build_under_a_new_version_with_requirements() {
        let f = Fixture::new("from");
        let file = f.dir.join("dist/app-linux-x86_64.AppImage");
        std::fs::write(&file, "dev build").unwrap();
        let releases = f.releases();
        let files = [file];
        let dev = Publish {
            channel: Some("dev"),
            requires: BTreeMap::from([("os".to_owned(), "2.0.0".to_owned())]),
            meta: BTreeMap::from([("protocol".to_owned(), serde_json::json!(3))]),
            ..Publish::new("0.0.0-dev.7", &files)
        };
        let published = releases.publish(&dev, &f.secret).unwrap();
        releases.finish(&published, &f.secret).unwrap();

        let promoted = Publish {
            from: Some("0.0.0-dev.7"),
            requires: BTreeMap::from([("os".to_owned(), "2.1.0".to_owned())]),
            ..Publish::new("1.0.0", &[])
        };
        let published = releases.publish(&promoted, &f.secret).unwrap();
        releases.finish(&published, &f.secret).unwrap();
        let release = releases.find("1.0.0").unwrap();
        assert_eq!(release.files, releases.find("0.0.0-dev.7").unwrap().files);
        assert_eq!(release.requires["os"], "2.1.0");
        assert_eq!(release.meta["protocol"], 3);
        assert_eq!(
            std::fs::read_to_string(f.dir.join("store/1.0.0/app-linux-x86_64.AppImage")).unwrap(),
            "dev build"
        );
        assert!(releases.publish(&promoted, &f.secret).is_ok());
        let changed = Publish {
            from: Some("0.0.0-dev.7"),
            ..Publish::new("1.0.0", &[])
        };
        assert!(releases.publish(&changed, &f.secret).is_err());
        let bad = Publish {
            requires: BTreeMap::from([("OS".to_owned(), "2".to_owned())]),
            ..Publish::new("1.0.1", &files)
        };
        assert!(releases.publish(&bad, &f.secret).is_err());
    }

    #[test]
    fn revokes_everything_below_a_floor() {
        let f = Fixture::new("floor");
        let releases = f.releases();
        f.publish("1.0.0", None).unwrap();
        f.publish("1.1.0-beta.1", None).unwrap();
        releases.promote("1.0.0", "lts", false, &f.secret).unwrap();
        assert!(releases.revoke_below("1.1.0", &f.secret).is_err());
        f.publish("1.1.0", None).unwrap();
        assert!(releases.revoke_below("1.1.0", &f.secret).is_err());
        releases.promote("1.1.0", "lts", false, &f.secret).unwrap();
        releases.promote("1.0.0", "lts", true, &f.secret).unwrap();
        let moved = releases.revoke_below("1.1.0", &f.secret).unwrap();
        assert_eq!(moved, [("lts".to_owned(), Version::parse("1.1.0").unwrap())]);
        assert_eq!(f.index().revoked_below.as_deref(), Some("1.1.0"));
        assert!(f.publish("1.0.5", Some("lts")).is_err());
        assert!(plain(releases.status().unwrap()).contains("everything below 1.1.0 is revoked"));
    }

    #[test]
    fn refreshes_and_rotates_keys() {
        let f = Fixture::new("rotate");
        f.publish("1.0.0", None).unwrap();
        let before = f.index().freshness.issued.unwrap();
        assert_eq!(f.releases().refresh(&f.secret).unwrap(), 2);
        assert!(f.index().freshness.issued.unwrap() >= before);

        std::thread::sleep(std::time::Duration::from_millis(1100));
        let since = now();
        f.publish("1.1.0", None).unwrap();
        let (new, backup) = (SecretKey::from_seed([10; 32]), SecretKey::from_seed([11; 32]));
        let releases = f.releases();
        let plan = releases
            .plan_rotation(&new.public(), 1, std::slice::from_ref(&f.public), Some(since))
            .unwrap();
        assert_eq!(plan.rotation.releases.keys().collect::<Vec<_>>(), ["1.0.0/manifest.json"]);
        assert_eq!(plan.dropped.len(), 1);
        let wait = innship_core::ROTATION_WAIT;
        let start = rotations(&f.storage, "app", b"app/v1\n", &f.public, &backup.public(), wait).unwrap();
        let json = releases.stage_rotation(&plan.rotation, &backup).unwrap();
        assert!(releases.cosign(&start, &new).is_err());
        assert!(releases.cosign(&start, &f.secret).is_ok());
        let cosignature = releases.cosignature(1, &json, &f.public).unwrap().unwrap();
        assert!(releases.cosignature(1, &json, &new.public()).unwrap().is_none());
        releases.write_rotation(&plan.rotation, &backup, Some(&cosignature)).unwrap();
        releases.clear_draft(1).unwrap();
        assert!(f.storage.list(DRAFTS).unwrap().is_empty());
        assert!(releases.write_rotation(&plan.rotation, &backup, None).is_err());

        let found = rotations(&f.storage, "app", b"app/v1\n", &f.public, &backup.public(), wait).unwrap();
        assert_eq!((found.valid.len(), found.next, found.pending.is_none()), (1, 2, true));
        assert_eq!((found.trusted.key.clone(), found.trusted.epoch), (new.public(), 1));
        assert_eq!(found.last_key_change(&f.public).map(|r| r.epoch), Some(1));
        let forged = rotations(&f.storage, "app", b"app/v1\n", &f.public, &new.public(), wait).unwrap();
        assert_eq!((forged.valid.len(), forged.skipped.as_slice()), (0, [1].as_slice()));

        let later = SecretKey::from_seed([12; 32]);
        let mut breach = plan.rotation.clone();
        (breach.epoch, breach.key) = (2, later.public().encode());
        releases.write_rotation(&breach, &backup, None).unwrap();
        let waiting = rotations(&f.storage, "app", b"app/v1\n", &f.public, &backup.public(), wait).unwrap();
        assert_eq!(waiting.pending.as_ref().map(|p| p.epoch), Some(2));
        assert_eq!((waiting.trusted.epoch, waiting.target().unwrap()), (1, later.public()));
        assert!(waiting.takes_effect().unwrap() >= now() + wait - 5);
        let waited = rotations(&f.storage, "app", b"app/v1\n", &f.public, &backup.public(), 0).unwrap();
        assert_eq!((waited.trusted.epoch, waited.pending.is_none()), (2, true));
        for epoch in ["2.json", "2.json.sig"] {
            std::fs::remove_file(f.dir.join("store/keys").join(epoch)).unwrap();
        }

        let public = new.public();
        let resigning = Releases {
            public: &public,
            kept: Some(&plan.rotation.releases),
            ..f.releases()
        };
        assert!(resigning.resign(&plan.rotation, &f.secret).is_err());
        let resigned = resigning.resign(&plan.rotation, &new).unwrap();
        let v = |text| Version::parse(text).unwrap();
        assert_eq!(resigned.revoked, [v("1.1.0")]);
        assert_eq!(resigned.moved, [("beta".to_owned(), v("1.0.0")), (STABLE.to_owned(), v("1.0.0"))]);
        assert!(resigning.resign(&plan.rotation, &new).is_err());

        assert!(f.releases().channels().is_err());
        let rotated = Releases {
            public: &public,
            ..f.releases()
        };
        assert_eq!(rotated.channels().unwrap()[STABLE].version, "1.0.0");
        assert!(plain(rotated.status().unwrap()).contains("1.1.0                    revoked"));
        let index = rotated.read_index().unwrap().unwrap();
        assert_eq!(index.releases.len(), 1);
        assert_eq!(index.revoked, ["1.1.0"]);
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

        let status = plain(releases.status().unwrap());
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
