//! Keeps an app released with `innship` up to date. [`Updater::check`] reads the signed pointer for the app's channel,
//! [`Updater::prepare`] downloads and verifies the update and stages it beside the app, and [`Updater::apply`] swaps it
//! in and starts it.
//!
//! Private builds are encrypted. The app gives the updater a key provider, usually a call to its own backend, and
//! [`Updater::prepare`] asks it for the build's key before it downloads and decrypts the update.
//!
//! The app that's replaced is the `.app` bundle on macOS, the AppImage named by `$APPIMAGE` on Linux, and the
//! executable on Windows.

use std::{
    fmt,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::Duration,
};

pub use innship_core::content::{content_key, decode_key};
use innship_core::{
    Hashing, SIG, channel_key,
    content::{Decryptor, NONCE_PREFIX},
};
pub use innship_core::{Manifest, PublicKey, STABLE, Version};
use ureq::{
    Agent,
    tls::{RootCerts, TlsConfig},
};

/// Passed to the copy an update starts, so a single-instance app doesn't hand off to the copy that's quitting.
pub const UPDATED: &str = "--updated";

const MANIFEST_LIMIT: u64 = 1 << 20;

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

/// A newer release, offered by the channel and signed with the pinned key.
#[derive(Clone, Debug)]
pub struct Update {
    pub version: String,
    pub manifest: Manifest,
    url: String,
    sha256: String,
    size: u64,
    sealed: Option<Sealed>,
}

#[derive(Clone, Debug)]
struct Sealed {
    build: String,
    nonce: [u8; NONCE_PREFIX],
    sha256: String,
    size: u64,
}

impl Update {
    /// The private build id, if this update is one.
    pub fn build(&self) -> Option<&str> {
        self.sealed.as_ref().map(|s| s.build.as_str())
    }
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
        let (Some(current), Some(asset)) = (&self.current, &self.asset) else {
            return Ok(None);
        };
        if self.installed().is_none() {
            return Ok(None);
        }
        let key = channel_key(&self.channel);
        let manifest = self.fetch(&key)?;
        let signature = self.fetch(&format!("{key}{SIG}"))?;
        if !self.key.verify(&self.context, &manifest, &signature) {
            return fail(format!("the {} update isn't signed with its release key", self.name));
        }
        let manifest = Manifest::parse(&manifest).map_err(Error)?;
        if manifest.name != self.name || manifest.channel.as_deref() != Some(&self.channel) {
            return fail(format!(
                "the update is for {} on {}, not {} on {}",
                manifest.name,
                manifest.channel.as_deref().unwrap_or("no channel"),
                self.name,
                self.channel
            ));
        }
        if !manifest.offers(current) {
            return Ok(None);
        }
        let Some(file) = manifest.files.get(asset) else {
            return Ok(None);
        };
        let path = manifest
            .file_path(asset)
            .ok_or_else(|| Error("the update's version isn't readable".into()))?;
        let sealed = match (&manifest.build, &file.encrypted) {
            (Some(build), Some(encrypted)) => Some(Sealed {
                build: build.clone(),
                nonce: decode_nonce(&encrypted.nonce)?,
                sha256: encrypted.sha256.to_ascii_lowercase(),
                size: encrypted.size,
            }),
            _ => None,
        };
        Ok(Some(Update {
            url: format!("{}/{path}", self.base),
            sha256: file.sha256.to_ascii_lowercase(),
            size: file.size,
            version: manifest.version.clone(),
            sealed,
            manifest,
        }))
    }

    fn fetch(&self, key: &str) -> Result<Vec<u8>> {
        let mut response = self.agent.get(format!("{}/{key}", self.base)).call()?;
        if !response.status().is_success() {
            return fail(format!("{key} answered {}", response.status()));
        }
        Ok(response.body_mut().with_config().limit(MANIFEST_LIMIT).read_to_vec()?)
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

    fn download(&self, update: &Update, to: &Path) -> Result<()> {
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
            self.download(update, &staged)?;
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
            self.download(update, &archive)?;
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
