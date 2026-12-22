//! Keeps an app released with `innship` up to date. [`Updater::check`] reads the signed pointer for the app's channel,
//! [`Updater::prepare`] downloads and verifies the update and stages it beside the app, and [`Updater::apply`] swaps it
//! in and starts it.
//!
//! Private builds are encrypted. The app gives the updater a key provider, usually a call to its own backend, and
//! [`Updater::prepare`] asks it for the build's key before it downloads and decrypts the update.
//!
//! The app that's replaced is the `.app` bundle on macOS, the AppImage named by `$APPIMAGE` on Linux, and the
//! executable on Windows.
//!
//! Apps that install updates their own way use [`Updater::newest`] and [`Updater::download`] instead, and
//! [`Updater::releases`] lists every release. Releases can require versions of things the client
//! [provides](Updater::provides), and the updater picks the newest one it can run.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub use innship_core::content::{content_key, decode_key};
use innship_core::{
    COSIG, Chain, ChunkList, Freshness, Hashing, INDEX, ROTATION_WAIT, RotationFile, SIG, Trusted, channel_key,
    chunks::{self, Chunk, Chunker},
    content::{Decryptor, NONCE_PREFIX},
    rotation_key, sha256_hex,
};
pub use innship_core::{Index, Listed, Manifest, PublicKey, STABLE, Version};
use ureq::{
    Agent,
    tls::{RootCerts, TlsConfig},
};

/// Passed to the copy an update starts, so a single-instance app doesn't hand off to the copy that's quitting.
pub const UPDATED: &str = "--updated";

const MANIFEST_LIMIT: u64 = 1 << 20;
const INDEX_LIMIT: u64 = 16 << 20;
const ROTATION_CHECK: Duration = Duration::from_secs(60);
const CHUNK_DOWNLOADS: usize = 6;
const CHUNK_TRIES: usize = 3;

#[derive(Debug)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self(error.to_string())
    }
}

impl From<ureq::Error> for Error {
    fn from(error: ureq::Error) -> Self {
        Self(error.to_string())
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

fn fail<T>(message: impl Into<String>) -> Result<T> {
    Err(Error(message.into()))
}

/// What the key provider is asked for: the key of one private build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRequest<'a> {
    pub name: &'a str,
    pub channel: &'a str,
    pub version: &'a str,
    pub build: &'a str,
}

type KeyProvider = dyn Fn(&KeyRequest) -> Result<[u8; 32], Box<dyn std::error::Error + Send + Sync>> + Send + Sync;

#[derive(Clone)]
struct Keys(Arc<KeyProvider>);

impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Keys")
    }
}

type Filter = dyn Fn(&Manifest) -> bool + Send + Sync;

#[derive(Clone)]
struct Accept(Arc<Filter>);

impl fmt::Debug for Accept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Accept")
    }
}

/// What the updater remembers between runs in its state directory.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct Memory {
    #[serde(default)]
    seen: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backup: Option<String>,
    /// When each rotation still waiting to take effect was first seen, by the SHA-256 of its file.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    rotations: BTreeMap<String, u64>,
    /// The rotation that was waiting to take effect at the last look.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<u64>,
}

/// Where the updater's walk through the rotations ended, and when it last looked for more.
#[derive(Clone, Debug)]
struct Trust {
    chain: Chain,
    first_seen: BTreeMap<String, u64>,
    checked: Instant,
}

/// A newer release, offered by the channel and signed with the pinned key.
#[derive(Clone, Debug)]
pub struct Update {
    pub version: String,
    pub manifest: Manifest,
    url: String,
    sha256: String,
    size: u64,
    sealed: Option<Sealed>,
    chunks: Option<ChunkList>,
}

#[derive(Clone, Debug)]
struct Sealed {
    build: String,
    nonce: [u8; NONCE_PREFIX],
    sha256: String,
    size: u64,
}

impl Update {
    /// Where the file is downloaded from.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The file's signed lowercase hex SHA-256, after decryption for a private build.
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// The file's signed size in bytes, after decryption for a private build.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The private build id, if this update is one.
    pub fn build(&self) -> Option<&str> {
        self.sealed.as_ref().map(|s| s.build.as_str())
    }

    /// Whether the file is stored as chunks, so [`Updater::download_reusing`] can skip what's already here.
    pub fn chunked(&self) -> bool {
        self.chunks.is_some()
    }
}

/// A release's own manifest as published, with its signature, for keeping beside downloaded files.
#[derive(Clone, Debug)]
pub struct Signed {
    pub manifest: Manifest,
    pub bytes: Vec<u8>,
    pub signature: Vec<u8>,
}

/// An update downloaded, checked and waiting beside the app, ready to swap in.
#[derive(Clone, Debug)]
pub struct Staged {
    pub version: String,
    current: PathBuf,
    staged: PathBuf,
}

/// Checks for and installs updates for one app.
#[derive(Clone, Debug)]
pub struct Updater {
    name: String,
    base: String,
    key: PublicKey,
    epoch: u64,
    wait: u64,
    trust: Arc<Mutex<Option<Trust>>>,
    backup: Option<PublicKey>,
    state: Option<PathBuf>,
    provided: BTreeMap<String, Version>,
    accept: Option<Accept>,
    context: Vec<u8>,
    channel: String,
    current: Option<Version>,
    asset: Option<String>,
    team: Option<String>,
    install: Option<PathBuf>,
    relaunch: String,
    keys: Option<Keys>,
    agent: Agent,
}

impl Updater {
    /// `name` and `context` match the project's `innship.toml`, `base_url` is its public URL and `public_key` its
    /// base64 public key.
    pub fn new(name: &str, base_url: &str, public_key: &str, context: &str) -> Result<Self> {
        let key = PublicKey::parse(public_key).map_err(|e| Error(e.to_string()))?;
        let agent = Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(20)))
            .http_status_as_error(false)
            .user_agent(concat!("innship-update/", env!("CARGO_PKG_VERSION")))
            .tls_config(TlsConfig::builder().root_certs(RootCerts::PlatformVerifier).build())
            .build()
            .into();
        Ok(Self {
            name: name.into(),
            base: base_url.trim_end_matches('/').into(),
            key,
            epoch: 0,
            wait: ROTATION_WAIT,
            trust: Arc::new(Mutex::new(None)),
            backup: None,
            state: None,
            provided: BTreeMap::new(),
            accept: None,
            context: context.as_bytes().to_vec(),
            channel: STABLE.into(),
            current: None,
            asset: default_asset(name),
            team: None,
            install: None,
            relaunch: UPDATED.into(),
            keys: None,
            agent,
        })
    }

    /// The channel to follow. Defaults to `stable`.
    pub fn channel(mut self, channel: &str) -> Self {
        self.channel = channel.into();
        self
    }

    /// This build's version, usually from `option_env!`. Builds without one never update.
    pub fn current(mut self, version: Option<&str>) -> Self {
        self.current = version.and_then(Version::parse);
        self
    }

    /// The release file for this platform. Defaults to [`default_asset`].
    pub fn asset(mut self, asset: &str) -> Self {
        self.asset = Some(asset.into());
        self
    }

    /// The Apple Developer ID team a macOS update must be signed by.
    pub fn team(mut self, team: &str) -> Self {
        self.team = Some(team.into());
        self
    }

    /// Replaces this path instead of the running app.
    pub fn install_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.install = Some(path.into());
        self
    }

    /// The argument the updated copy is started with. Defaults to [`UPDATED`].
    pub fn relaunch_arg(mut self, arg: &str) -> Self {
        self.relaunch = arg.into();
        self
    }

    /// How the updater gets a private build's 32-byte key, usually by asking the app's backend. Public releases never
    /// call it.
    pub fn key_provider<F>(mut self, provider: F) -> Self
    where
        F: Fn(&KeyRequest) -> Result<[u8; 32], Box<dyn std::error::Error + Send + Sync>> + Send + Sync + 'static,
    {
        self.keys = Some(Keys(Arc::new(provider)));
        self
    }

    /// Something this client runs on, at a version, for releases that require it.
    pub fn provides(mut self, name: &str, version: &str) -> Result<Self> {
        let version = Version::parse(version).ok_or_else(|| Error(format!("{version:?} isn't a version")))?;
        self.provided.insert(name.into(), version);
        Ok(self)
    }

    /// Only releases this returns true for are offered, on top of their requirements.
    pub fn accept<F>(mut self, filter: F) -> Self
    where
        F: Fn(&Manifest) -> bool + Send + Sync + 'static,
    {
        self.accept = Some(Accept(Arc::new(filter)));
        self
    }

    /// A directory where the updater remembers the newest signing times it has trusted, so it refuses older pointers
    /// replayed by a mirror or attacker, and the newest key rotation it has followed.
    pub fn state_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.state = Some(dir.into());
        self
    }

    /// The project's backup public key. Before trusting anything signed, the updater follows the project's key
    /// rotations to its newest signing key, and stops trusting the keys those rotations retired. A rotation signed
    /// with both the backup key and the signing key takes effect at once. One signed with only the backup key, as
    /// after a breach, retires the signing key at once but only trusts the new one after [`Self::rotation_wait`].
    pub fn backup_key(mut self, public_key: &str) -> Result<Self> {
        self.backup = Some(PublicKey::parse(public_key).map_err(|e| Error(e.to_string()))?);
        Ok(self)
    }

    /// The epoch of the key given to [`Self::new`], as `innship key` prints it. Defaults to 0, the project's first
    /// key. Rotations up to it are never followed, so a build that pins a newer key can't be moved back to a retired
    /// one, even without a state directory. The backup key given to [`Self::backup_key`] must be the one current at
    /// that epoch too.
    pub fn key_epoch(mut self, epoch: u64) -> Self {
        self.epoch = epoch;
        self
    }

    /// How long a rotation signed with only the backup key waits before the updater trusts the keys it names, counted
    /// from when the updater first saw it. Defaults to three days, and should match `wait` in the project's
    /// innship.toml. Without a state directory the count starts again each time the app starts.
    pub fn rotation_wait(mut self, wait: Duration) -> Self {
        self.wait = wait.as_secs();
        self
    }

    fn runs(&self, release: &Manifest) -> bool {
        release.runs_on(&self.provided) && self.accept.as_ref().is_none_or(|accept| (accept.0)(release))
    }

    fn memory_path(&self) -> Option<PathBuf> {
        Some(self.state.as_ref()?.join(format!("{}.json", self.name)))
    }

    fn memory(&self) -> Memory {
        self.memory_path()
            .and_then(|path| fs::read(path).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    fn remember(&self, change: impl FnOnce(&mut Memory)) -> Result<()> {
        let Some(path) = self.memory_path() else {
            return Ok(());
        };
        let mut memory = self.memory();
        change(&mut memory);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let temporary = path.with_extension("json.new");
        fs::write(&temporary, serde_json::to_vec_pretty(&memory).map_err(|e| Error(e.to_string()))?)?;
        fs::rename(temporary, path)?;
        Ok(())
    }

    /// Fetches `key` and its signature, checks it's signed with the project's current key, and that it's fresh.
    fn fetch_signed(&self, key: &str, limit: u64) -> Result<(Vec<u8>, Freshness)> {
        let bytes = self.fetch_limited(key, limit)?;
        let signature = self.fetch(&format!("{key}{SIG}"))?;
        if !self.verify(&bytes, &signature)? {
            return fail(format!("{key} for {} isn't signed with its release key", self.name));
        }
        let freshness: Freshness = serde_json::from_slice(&bytes).map_err(|e| Error(format!("{key} isn't readable: {e}")))?;
        let seen = self.memory().seen.get(key).copied();
        freshness
            .check(now(), seen)
            .map_err(|problem| Error(format!("{key} for {} can't be trusted: {problem}", self.name)))?;
        Ok((bytes, freshness))
    }

    fn trust(&self, key: &str, freshness: Freshness) -> Result<()> {
        let Some(issued) = freshness.issued else {
            return Ok(());
        };
        self.remember(|memory| {
            let seen = memory.seen.entry(key.into()).or_default();
            *seen = (*seen).max(issued);
        })
    }

    /// Whether `signature` is the project's signature over `data`, with the pinned key or one a rotation moved to.
    /// It never goes to the network, so it suits checking copies kept on disk. While a rotation is waiting to take
    /// effect, nothing is.
    pub fn trusted(&self, data: &[u8], signature: &[u8]) -> bool {
        let followed = self
            .trust
            .lock()
            .ok()
            .and_then(|trust| trust.as_ref().map(|t| t.chain.key().cloned()));
        let key = match followed {
            Some(key) => key,
            None if self.memory().pending.is_some() => None,
            None => self.remembered().map(|trusted| trusted.key).or_else(|| Some(self.key.clone())),
        };
        key.is_some_and(|key| key.verify(&self.context, data, signature))
    }

    /// The pinned keys, or newer ones this updater followed rotations to in an earlier run.
    fn remembered(&self) -> Option<Trusted> {
        let backup = self.backup.clone()?;
        let memory = self.memory();
        let parse = |key: Option<String>| key.and_then(|key| PublicKey::parse(&key).ok());
        match (memory.epoch, parse(memory.key), parse(memory.backup)) {
            (Some(epoch), Some(key), remembered_backup) if epoch > self.epoch => Some(Trusted {
                key,
                backup: remembered_backup.unwrap_or(backup),
                epoch,
            }),
            _ => Some(Trusted {
                key: self.key.clone(),
                backup,
                epoch: self.epoch,
            }),
        }
    }

    /// The project's current signing key, after following any rotations published since the last look.
    fn current_key(&self) -> Result<PublicKey> {
        let mut trust = self.trust.lock().map_err(|_| Error("the key lock is poisoned".into()))?;
        let fresh = trust.as_ref().is_some_and(|t| t.checked.elapsed() < ROTATION_CHECK);
        if !fresh {
            let Some(start) = trust.as_ref().map(|t| t.chain.trusted.clone()).or_else(|| self.remembered()) else {
                return Ok(self.key.clone());
            };
            let first_seen = trust.as_ref().map(|t| t.first_seen.clone()).unwrap_or_default();
            *trust = Some(self.follow(start, first_seen)?);
        }
        let chain = &trust.as_ref().expect("just followed").chain;
        match (chain.key(), &chain.pending) {
            (Some(key), _) => Ok(key.clone()),
            (None, Some(pending)) => fail(format!(
                "{}'s signing key was retired by key rotation {}, and the updater trusts its replacement once the \
                 rotation has waited {} hours",
                self.name,
                pending.epoch,
                self.wait / 3600
            )),
            (None, None) => unreachable!("a chain without a pending rotation has a key"),
        }
    }

    /// Reads the rotations after the trusted epoch until one is missing, and walks them.
    fn follow(&self, start: Trusted, mut first_seen: BTreeMap<String, u64>) -> Result<Trust> {
        let mut files = Vec::new();
        let mut epoch = start.epoch + 1;
        while let Some(bytes) = self.fetch_optional(&rotation_key(epoch), INDEX_LIMIT)? {
            let signature = self
                .fetch_optional(&format!("{}{SIG}", rotation_key(epoch)), MANIFEST_LIMIT)?
                .unwrap_or_default();
            let cosignature = self.fetch_optional(&format!("{}{COSIG}", rotation_key(epoch)), MANIFEST_LIMIT)?;
            files.push(RotationFile {
                epoch,
                bytes,
                signature,
                cosignature,
            });
            epoch += 1;
        }
        let now = now();
        first_seen.extend(self.memory().rotations);
        let hashes: BTreeMap<u64, String> = files.iter().map(|f| (f.epoch, sha256_hex(&f.bytes))).collect();
        for hash in hashes.values() {
            first_seen.entry(hash.clone()).or_insert(now);
        }
        let waited = |rotation: &innship_core::KeyRotation| {
            let seen = hashes.get(&rotation.epoch).and_then(|hash| first_seen.get(hash)).copied();
            seen.is_some_and(|seen| now.saturating_sub(seen) >= self.wait)
        };
        let chain = start.clone().walk(&self.name, &self.context, &files, waited);
        first_seen.retain(|hash, _| hashes.iter().any(|(epoch, h)| h == hash && *epoch > chain.trusted.epoch));
        let moved = chain.trusted.epoch > start.epoch;
        let pending = chain.pending.as_ref().map(|p| p.epoch);
        let memory = self.memory();
        if moved || memory.rotations != first_seen || memory.pending != pending {
            self.remember(|memory| {
                if moved {
                    memory.key = Some(chain.trusted.key.encode());
                    memory.backup = Some(chain.trusted.backup.encode());
                    memory.epoch = Some(chain.trusted.epoch);
                }
                memory.rotations = first_seen.clone();
                memory.pending = pending;
            })?;
        }
        Ok(Trust {
            chain,
            first_seen,
            checked: Instant::now(),
        })
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<bool> {
        Ok(self.current_key()?.verify(&self.context, data, signature))
    }

    /// The channel's signed pointer: the release it's on, with the current revocations.
    pub fn pointer(&self) -> Result<Manifest> {
        let key = channel_key(&self.channel);
        let (bytes, freshness) = self.fetch_signed(&key, MANIFEST_LIMIT)?;
        let manifest = Manifest::parse(&bytes).map_err(Error)?;
        if manifest.name != self.name || manifest.channel.as_deref() != Some(&self.channel) {
            return fail(format!(
                "the pointer is for {} on {}, not {} on {}",
                manifest.name,
                manifest.channel.as_deref().unwrap_or("no channel"),
                self.name,
                self.channel
            ));
        }
        self.trust(&key, freshness)?;
        Ok(manifest)
    }

    /// A public release's own signed manifest, as stored beside its files.
    pub fn signed(&self, version: &str) -> Result<Signed> {
        let version = Version::parse(version).ok_or_else(|| Error(format!("{version:?} isn't a version")))?;
        let key = innship_core::file_key(&version, innship_core::MANIFEST);
        let bytes = self.fetch(&key)?;
        let signature = self.fetch(&format!("{key}{SIG}"))?;
        if !self.verify(&bytes, &signature)? {
            return fail(format!("{key} for {} isn't signed with its release key", self.name));
        }
        let manifest = Manifest::parse(&bytes).map_err(Error)?;
        if manifest.name != self.name || manifest.parsed_version().ok() != Some(version) {
            return fail(format!("{key} is for {} {}", manifest.name, manifest.version));
        }
        Ok(Signed {
            manifest,
            bytes,
            signature,
        })
    }

    /// The signed list of every public release and the channels each has been on.
    pub fn releases(&self) -> Result<Index> {
        let (bytes, freshness) = self.fetch_signed(INDEX, INDEX_LIMIT)?;
        let index = Index::parse(&bytes).map_err(Error)?;
        if index.name != self.name {
            return fail(format!("the release list is for {}, not {}", index.name, self.name));
        }
        self.trust(INDEX, freshness)?;
        Ok(index)
    }

    /// The newest release on the channel that this client can run and should move to, or with no current version,
    /// the newest it can run at all. With an asset set, only releases that have it count. The channel's pointer is
    /// used when it qualifies; otherwise the release list is searched.
    pub fn newest(&self) -> Result<Option<Manifest>> {
        let has_asset = |release: &Manifest| self.asset.as_ref().is_none_or(|asset| release.files.contains_key(asset));
        let pointer = self.pointer()?;
        let pointed = pointer.parsed_version().map_err(Error)?;
        let wanted = |release: &Manifest| self.runs(release) && has_asset(release);
        if wanted(&pointer) && !pointer.is_revoked(&pointed) {
            return Ok(match &self.current {
                Some(current) if !pointer.offers(current) => None,
                _ => Some(pointer),
            });
        }
        let index = self.releases()?;
        let mut picked = index.pick(&self.channel, self.current.as_ref(), wanted).cloned();
        if let Some(release) = &mut picked {
            release.channel = Some(self.channel.clone());
            (release.revoked, release.revoked_below) = index.revocations().fields();
        }
        Ok(picked)
    }

    /// What an update replaces, if this copy can update itself.
    pub fn installed(&self) -> Option<PathBuf> {
        if let Some(path) = &self.install {
            return Some(path.clone());
        }
        let exe = std::env::current_exe().ok()?;
        if cfg!(target_os = "macos") {
            exe.ancestors()
                .nth(3)
                .filter(|path| path.extension().is_some_and(|e| e == "app"))
                .map(Path::to_owned)
        } else if cfg!(target_os = "linux") {
            std::env::var_os("APPIMAGE").map(PathBuf::from)
        } else {
            Some(exe)
        }
    }

    /// The channel's release, if it's signed and this copy should move to it.
    pub fn check(&self) -> Result<Option<Update>> {
        let (Some(_), Some(asset)) = (&self.current, &self.asset) else {
            return Ok(None);
        };
        if self.installed().is_none() {
            return Ok(None);
        }
        match self.newest()? {
            Some(release) => self.update(&release, asset).map(Some),
            None => Ok(None),
        }
    }

    /// One file of a release, ready for [`Self::download`].
    pub fn update(&self, release: &Manifest, file_name: &str) -> Result<Update> {
        let file = release
            .files
            .get(file_name)
            .ok_or_else(|| Error(format!("{} has no {file_name}", release.version)))?;
        let path = release
            .file_path(file_name)
            .ok_or_else(|| Error("the release's version isn't readable".into()))?;
        let sealed = match (&release.build, &file.encrypted) {
            (Some(build), Some(encrypted)) => Some(Sealed {
                build: build.clone(),
                nonce: decode_nonce(&encrypted.nonce)?,
                sha256: encrypted.sha256.to_ascii_lowercase(),
                size: encrypted.size,
            }),
            _ => None,
        };
        Ok(Update {
            url: format!("{}/{path}", self.base),
            sha256: file.sha256.to_ascii_lowercase(),
            size: file.size,
            version: release.version.clone(),
            sealed,
            chunks: file.chunks.clone(),
            manifest: release.clone(),
        })
    }

    /// Downloads a release's file to `to`, checked against its signed hash. Nothing is left at `to` if it fails.
    pub fn download(&self, update: &Update, to: &Path) -> Result<()> {
        self.download_file(update, to)
    }

    /// Like [`Self::download`], but a chunked file is rebuilt from any of its chunks found in `seeds`, such as an
    /// older copy of it, and only the rest are downloaded. `progress` gets the bytes downloaded so far and how many
    /// have to be.
    pub fn download_reusing(&self, update: &Update, to: &Path, seeds: &[PathBuf], progress: &mut dyn FnMut(u64, u64)) -> Result<()> {
        let Some(list) = &update.chunks else {
            self.download_file(update, to)?;
            progress(update.size, update.size);
            return Ok(());
        };
        let parts = sibling(to, "chunks")?;
        let downloaded = self.download_chunked(update, list, to, &parts, seeds, progress);
        let _ = fs::remove_dir_all(&parts);
        if downloaded.is_err() {
            let _ = fs::remove_file(to);
        }
        downloaded
    }

    fn download_chunked(
        &self,
        update: &Update,
        list: &ChunkList,
        to: &Path,
        parts: &Path,
        seeds: &[PathBuf],
        progress: &mut dyn FnMut(u64, u64),
    ) -> Result<()> {
        let bytes = get(&self.agent, &update.url, list.size)?;
        if bytes.len() as u64 != list.size || sha256_hex(&bytes) != list.sha256 {
            return fail("the chunk list didn't download correctly");
        }
        let chunks = chunks::decode(&bytes).map_err(Error)?;
        if chunks.iter().map(|c| u64::from(c.size)).sum::<u64>() != update.size {
            return fail("the chunk list doesn't add up to the signed file");
        }
        let wanted: HashSet<[u8; 32]> = chunks.iter().map(|c| c.sha256).collect();
        let mut local: HashMap<[u8; 32], (usize, u64)> = HashMap::new();
        for (n, seed) in seeds.iter().enumerate() {
            let Ok(file) = File::open(seed) else { continue };
            let mut chunker = Chunker::new(file);
            while let Some((offset, data)) = chunker.next_chunk()? {
                let chunk = Chunk::of(data);
                if wanted.contains(&chunk.sha256) {
                    local.entry(chunk.sha256).or_insert((n, offset));
                }
            }
        }
        let mut missing: Vec<Chunk> = Vec::new();
        let mut queued = HashSet::new();
        for chunk in &chunks {
            if !local.contains_key(&chunk.sha256) && queued.insert(chunk.sha256) {
                missing.push(*chunk);
            }
        }
        let needed: u64 = missing.iter().map(|c| u64::from(c.size)).sum();
        progress(0, needed);
        fs::create_dir_all(parts)?;
        self.fetch_chunks(&missing, parts, needed, progress)?;

        let mut out = Hashing::new(File::create(to)?);
        let mut open: HashMap<usize, File> = HashMap::new();
        let mut buf = vec![0; chunks::MAX];
        for chunk in &chunks {
            let data = &mut buf[..chunk.size as usize];
            match local.get(&chunk.sha256) {
                Some(&(n, offset)) => {
                    let file = match open.entry(n) {
                        std::collections::hash_map::Entry::Occupied(file) => file.into_mut(),
                        std::collections::hash_map::Entry::Vacant(slot) => slot.insert(File::open(&seeds[n])?),
                    };
                    file.seek(SeekFrom::Start(offset))?;
                    file.read_exact(data)?;
                }
                None => File::open(parts.join(chunk.hex()))?.read_exact(data)?,
            }
            if Chunk::of(data) != *chunk {
                return fail("a chunk changed while the update was being put together");
            }
            out.write_all(data)?;
        }
        let (sha256, size, file) = out.finish();
        file.sync_all()?;
        if size != update.size || sha256 != update.sha256 {
            return fail("the update didn't download correctly");
        }
        Ok(())
    }

    fn fetch_chunks(&self, missing: &[Chunk], parts: &Path, needed: u64, progress: &mut dyn FnMut(u64, u64)) -> Result<()> {
        let next = AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        let (sent, received) = mpsc::channel::<Result<u64>>();
        std::thread::scope(|scope| {
            for _ in 0..CHUNK_DOWNLOADS.min(missing.len()) {
                let sent = sent.clone();
                let (next, stop) = (&next, &stop);
                scope.spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let Some(chunk) = missing.get(next.fetch_add(1, Ordering::Relaxed)) else {
                            break;
                        };
                        let fetched = self.fetch_chunk(chunk, parts);
                        if fetched.is_err() {
                            stop.store(true, Ordering::Relaxed);
                        }
                        if sent.send(fetched.map(|()| u64::from(chunk.size))).is_err() {
                            break;
                        }
                    }
                });
            }
            drop(sent);
            let mut done = 0;
            let mut failed = None;
            for fetched in received {
                match fetched {
                    Ok(size) => {
                        done += size;
                        progress(done, needed);
                    }
                    Err(error) => {
                        stop.store(true, Ordering::Relaxed);
                        failed.get_or_insert(error);
                    }
                }
            }
            failed.map_or(Ok(()), Err)
        })
    }

    fn fetch_chunk(&self, chunk: &Chunk, parts: &Path) -> Result<()> {
        let url = format!("{}/{}", self.base, chunk.key());
        let mut last = Error("no tries".into());
        for _ in 0..CHUNK_TRIES {
            match get(&self.agent, &url, u64::from(chunk.size)) {
                Ok(data) if Chunk::of(&data) == *chunk => {
                    fs::write(parts.join(chunk.hex()), data)?;
                    return Ok(());
                }
                Ok(_) => last = Error(format!("chunk {} didn't download correctly", chunk.hex())),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    fn fetch(&self, key: &str) -> Result<Vec<u8>> {
        self.fetch_limited(key, MANIFEST_LIMIT)
    }

    fn fetch_optional(&self, key: &str, limit: u64) -> Result<Option<Vec<u8>>> {
        let mut response = self.agent.get(format!("{}/{key}", self.base)).call()?;
        if response.status() == 404 {
            return Ok(None);
        }
        if !response.status().is_success() {
            return fail(format!("{key} answered {}", response.status()));
        }
        Ok(Some(response.body_mut().with_config().limit(limit).read_to_vec()?))
    }

    fn fetch_limited(&self, key: &str, limit: u64) -> Result<Vec<u8>> {
        let mut response = self.agent.get(format!("{}/{key}", self.base)).call()?;
        if !response.status().is_success() {
            return fail(format!("{key} answered {}", response.status()));
        }
        Ok(response.body_mut().with_config().limit(limit).read_to_vec()?)
    }

    fn content_key(&self, update: &Update, sealed: &Sealed) -> Result<[u8; 32]> {
        let keys = self
            .keys
            .as_ref()
            .ok_or_else(|| Error(format!("{} is a private build and the updater has no key provider", update.version)))?;
        let request = KeyRequest {
            name: &self.name,
            channel: &self.channel,
            version: &update.version,
            build: &sealed.build,
        };
        (keys.0)(&request).map_err(|e| Error(format!("couldn't get the key for {}: {e}", update.version)))
    }

    fn download_file(&self, update: &Update, to: &Path) -> Result<()> {
        if update.chunks.is_some() {
            return self.download_reusing(update, to, &[], &mut |_, _| {});
        }
        let key = match &update.sealed {
            Some(sealed) => Some(self.content_key(update, sealed)?),
            None => None,
        };
        let downloaded = self.download_into(update, key, to);
        if downloaded.is_err() {
            let _ = fs::remove_file(to);
        }
        downloaded
    }

    fn download_into(&self, update: &Update, key: Option<[u8; 32]>, to: &Path) -> Result<()> {
        let (sha256, size) = match &update.sealed {
            Some(sealed) => (&sealed.sha256, sealed.size),
            None => (&update.sha256, update.size),
        };
        let mut response = self.agent.get(&update.url).call()?;
        if !response.status().is_success() {
            return fail(format!("the update answered {}", response.status()));
        }
        let mut body = response.body_mut().with_config().limit(size.saturating_add(1)).reader();
        let plain = Hashing::new(File::create(to)?);
        let sink = match (key, &update.sealed) {
            (Some(key), Some(sealed)) => Sink::Sealed(Decryptor::new(&key, sealed.nonce, plain)),
            _ => Sink::Plain(plain),
        };
        let mut received = Hashing::new(sink);
        let mut buf = vec![0; 1 << 16];
        loop {
            let read = body.read(&mut buf)?;
            if read == 0 {
                break;
            }
            received.write_all(&buf[..read])?;
        }
        let (got_sha256, got_size, sink) = received.finish();
        if got_size != size || got_sha256 != *sha256 {
            return fail("the update didn't download correctly");
        }
        let plain = match sink {
            Sink::Sealed(decryptor) => decryptor.finish()?,
            Sink::Plain(plain) => plain,
        };
        let (plain_sha256, plain_size, file) = plain.finish();
        file.sync_all()?;
        if plain_size != update.size || plain_sha256 != update.sha256 {
            return fail("the update didn't decrypt to the signed release");
        }
        Ok(())
    }

    /// Downloads the update, checks it and stages it beside the app.
    pub fn prepare(&self, update: &Update) -> Result<Staged> {
        let current = self.installed().ok_or_else(|| Error("this copy can't update itself".into()))?;
        let staged = sibling(&current, "new")?;
        remove(&staged);
        let asset = self.asset.as_deref().unwrap_or_default();
        if asset.ends_with(".dmg") || asset.ends_with(".zip") {
            self.stage_app(update, asset, &staged)?;
        } else {
            self.download_file(update, &staged)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))?;
            }
        }
        Ok(Staged {
            version: update.version.clone(),
            current,
            staged,
        })
    }

    fn stage_app(&self, update: &Update, asset: &str, staged: &Path) -> Result<()> {
        if !cfg!(target_os = "macos") {
            return fail(format!("{asset} updates are only for macOS apps"));
        }
        let work = std::env::temp_dir().join(format!("innship-update-{}-{}", self.name, std::process::id()));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work)?;
        let archive = work.join(asset);
        let unpacked = work.join("unpacked");
        let copied = (|| {
            self.download_file(update, &archive)?;
            let dmg = asset.ends_with(".dmg");
            if dmg {
                run(Command::new("hdiutil")
                    .args(["attach", "-nobrowse", "-readonly", "-noautoopen", "-mountpoint"])
                    .arg(&unpacked)
                    .arg(&archive))?;
            } else {
                run(Command::new("ditto").args(["-x", "-k"]).arg(&archive).arg(&unpacked))?;
            }
            let copied =
                find_app(&unpacked).and_then(|app| run(Command::new("ditto").args(["--noextattr", "--noqtn"]).arg(&app).arg(staged)));
            if dmg {
                let _ = run(Command::new("hdiutil").args(["detach", "-quiet"]).arg(&unpacked));
            }
            copied
        })();
        let _ = fs::remove_dir_all(&work);
        copied?;
        if let Some(team) = &self.team {
            let requirement = format!("anchor apple generic and certificate leaf[subject.OU] = \"{team}\"");
            if let Err(error) = run(Command::new("codesign")
                .args(["--verify", "--deep", "--strict", &format!("-R={requirement}")])
                .arg(staged))
            {
                remove(staged);
                return fail(format!("the update isn't signed by team {team}: {error}"));
            }
        }
        Ok(())
    }

    /// Swaps the staged update in and starts it. The caller should quit once this returns.
    pub fn apply(&self, staged: &Staged) -> Result<()> {
        staged.swap()?;
        if cfg!(target_os = "macos") && staged.current.extension().is_some_and(|e| e == "app") {
            Command::new("open")
                .arg("-n")
                .arg(&staged.current)
                .args(["--args", &self.relaunch])
                .spawn()?;
        } else {
            Command::new(&staged.current).arg(&self.relaunch).spawn()?;
        }
        Ok(())
    }

    /// Removes what the last update left behind. Windows can't delete a running executable, so call this on start.
    pub fn tidy(&self) {
        if let Some(current) = self.installed()
            && let Ok(old) = sibling(&current, "old")
        {
            remove(&old);
        }
    }
}

impl Staged {
    /// Swaps the staged update in without starting it. On Windows the old copy stays until [`Updater::tidy`].
    pub fn swap(&self) -> Result<()> {
        let old = sibling(&self.current, "old")?;
        remove(&old);
        fs::rename(&self.current, &old)?;
        if let Err(error) = fs::rename(&self.staged, &self.current) {
            let _ = fs::rename(&old, &self.current);
            return Err(error.into());
        }
        if !cfg!(windows) {
            remove(&old);
        }
        Ok(())
    }

    /// Where the update is staged.
    pub fn path(&self) -> &Path {
        &self.staged
    }
}

/// The release file `innship` expects for this platform: `<name>-macos.dmg`, `<name>-windows-<arch>.exe` or
/// `<name>-linux-<arch>.AppImage`, where arch is `x86_64` or `aarch64`.
pub fn default_asset(name: &str) -> Option<String> {
    let arch = if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        return None;
    };
    if cfg!(target_os = "macos") {
        Some(format!("{name}-macos.dmg"))
    } else if cfg!(windows) {
        Some(format!("{name}-windows-{arch}.exe"))
    } else if cfg!(target_os = "linux") {
        Some(format!("{name}-linux-{arch}.AppImage"))
    } else {
        None
    }
}

enum Sink {
    Plain(Hashing<File>),
    Sealed(Decryptor<Hashing<File>>),
}

impl Write for Sink {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(w) => w.write(data),
            Self::Sealed(w) => w.write(data),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(w) => w.flush(),
            Self::Sealed(w) => w.flush(),
        }
    }
}

fn get(agent: &Agent, url: &str, size: u64) -> Result<Vec<u8>> {
    let mut response = agent.get(url).call()?;
    if !response.status().is_success() {
        return fail(format!("{url} answered {}", response.status()));
    }
    Ok(response.body_mut().with_config().limit(size.saturating_add(1)).read_to_vec()?)
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn decode_nonce(text: &str) -> Result<[u8; NONCE_PREFIX]> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    URL_SAFE_NO_PAD
        .decode(text)
        .ok()
        .and_then(|n| n.try_into().ok())
        .ok_or_else(|| Error("the update's nonce isn't readable".into()))
}

fn find_app(dir: &Path) -> Result<PathBuf> {
    fs::read_dir(dir)?
        .flatten()
        .map(|entry| entry.path())
        .find(|path| path.extension().is_some_and(|e| e == "app"))
        .ok_or_else(|| Error("the update has no app in it".into()))
}

fn sibling(path: &Path, kind: &str) -> Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| Error("this copy can't update itself".into()))?
        .to_string_lossy();
    Ok(path.with_file_name(format!(".{name}.{kind}")))
}

fn remove(path: &Path) {
    if path.is_dir() {
        let _ = fs::remove_dir_all(path);
    } else {
        let _ = fs::remove_file(path);
    }
}

fn run(command: &mut Command) -> Result<()> {
    let output = command.output()?;
    if !output.status.success() {
        return fail(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }
    Ok(())
}
