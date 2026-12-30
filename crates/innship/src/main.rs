mod certificate;
mod cloudflare;
mod config;
mod github;
mod innos;
mod keys;
mod macos;
mod manage;
mod release;
mod storage;
mod ui;

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use innship_core::{INDEX, MANIFEST, PublicKey, SIG, SecretKey};

use crate::{
    config::Config,
    release::{Publish, Releases, Rotations},
    storage::{Body, Storage},
};

/// Sign, publish, promote and revoke releases of self-updating apps, and sign and notarize them for macOS.
#[derive(Parser)]
#[command(name = "innship", version, styles = ui::styles())]
struct Cli {
    /// The project's config. Defaults to innship.toml in the current directory.
    #[arg(long, global = true, env = "INNSHIP_CONFIG")]
    config: Option<PathBuf>,
    /// Where releases are kept, as s3://bucket/prefix or file:///dir. Overrides storage in innship.toml.
    #[arg(long, global = true, env = "INNSHIP_STORAGE")]
    storage: Option<String>,
    /// Which of innship.toml's [projects] to act on. Key commands act on all of them without it.
    #[arg(long, short, global = true, env = "INNSHIP_PROJECT")]
    project: Option<String>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Makes a signing key, writes it to a private file and prints its public key.
    Keygen {
        /// Where the secret goes. Defaults to innship.key, or innship-content.key with --content.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Also writes the public key here.
        #[arg(long, conflicts_with = "content")]
        public: Option<PathBuf>,
        /// Makes a content secret for private builds instead.
        #[arg(long)]
        content: bool,
    },
    /// Prints a private build's content key, derived from INNSHIP_CONTENT_SECRET, in base64url.
    ContentKey {
        /// A private build id, or a version with one private build.
        build: String,
    },
    /// Writes <file>.sig beside each file, signed with INNSHIP_SIGNING_KEY.
    Sign {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// The signing context. Defaults to context in innship.toml.
        #[arg(long)]
        context: Option<String>,
    },
    /// Checks a file's detached signature.
    Verify {
        file: PathBuf,
        /// The signature. Defaults to <file>.sig.
        #[arg(long)]
        signature: Option<PathBuf>,
        /// The signing context. Defaults to context in innship.toml.
        #[arg(long)]
        context: Option<String>,
        /// The public key, in base64 or as a path. Defaults to public_key in innship.toml.
        #[arg(long)]
        public_key: Option<String>,
    },
    /// Lists AppImages in the innos-apps.json a website serves, so innaticalOS can check they're yours.
    ///
    /// Without files, lists every public release's AppImages and puts the list beside them in storage.
    Innos {
        /// The app's ID: your domain backwards and a name, such as com.acme.editor. It should never change.
        id: String,
        /// AppImages to add to the list at --out.
        files: Vec<PathBuf>,
        /// The list to add them to. Defaults to innos-apps.json.
        #[arg(long, requires = "files")]
        out: Option<PathBuf>,
        /// Also signs each one with the signing key. innaticalOS then only accepts updates signed with it.
        #[arg(long)]
        sign: bool,
    },
    /// Uploads a release's files and signed manifest, then points a channel at it.
    Publish {
        /// The release's version, such as 1.2.3 or v1.2.3-beta.1.
        #[arg(long)]
        version: String,
        /// The channel to point at it. Defaults to stable for releases and beta for pre-releases.
        #[arg(long)]
        channel: Option<String>,
        /// Also attaches the files and manifest to this GitHub release, creating it if needed.
        #[arg(long)]
        github_release: Option<String>,
        /// Allows moving a channel backwards or putting a pre-release or private build on stable.
        #[arg(long)]
        force: bool,
        /// Encrypts the release as a private build. Channels marked private in innship.toml always are.
        #[arg(long)]
        private: bool,
        /// Publishes the files of this published release under the new version, without rebuilding them.
        #[arg(long, value_name = "VERSION")]
        from: Option<String>,
        /// The oldest version of something this release runs on, as name=version. Repeat for more.
        #[arg(long, value_name = "NAME=VERSION")]
        requires: Vec<String>,
        /// Signs anything else with the release, as name=value. JSON values are kept as JSON. Repeat for more.
        #[arg(long, value_name = "NAME=VALUE")]
        meta: Vec<String>,
        #[arg(required_unless_present = "from")]
        files: Vec<PathBuf>,
    },
    /// Points a channel at a published release.
    Promote {
        /// A version, or a private build id.
        version: String,
        #[arg(long)]
        to: String,
        /// Allows moving a channel backwards or putting a pre-release on stable.
        #[arg(long)]
        force: bool,
    },
    /// Revokes a release and moves every channel on it back to the newest earlier one.
    Revoke {
        #[arg(required_unless_present = "below")]
        version: Option<String>,
        /// Revokes every version below this one instead.
        #[arg(long, conflicts_with = "version")]
        below: Option<String>,
    },
    /// Revokes a release and deletes its files, so its version can be published again.
    Delete { version: String },
    /// Re-signs the channel pointers and the index so they don't expire. Run it on a schedule when lifetime is set.
    Refresh,
    /// Makes the project's signing and backup keys, puts each where it belongs, and writes innship.toml.
    Init(manage::InitArgs),
    /// Moves the project to a new signing key, signed with the backup key and co-signed by CI's current one, so
    /// clients follow it at once.
    Rotate(manage::RotateArgs),
    /// Retires a leaked signing key and every release uploaded since it may have leaked, replaces CI's signing key and
    /// storage credentials, and has CI re-sign what's left.
    Breach(manage::BreachArgs),
    /// Re-signs the releases the newest key rotation kept with INNSHIP_SIGNING_KEY, the key it moved to, and moves
    /// channels off the ones it dropped.
    Resign,
    /// Co-signs the drafted rotation with INNSHIP_SIGNING_KEY, so it takes effect without waiting. Runs in CI.
    Cosign,
    /// Looks after the backup key.
    Backup {
        #[command(subcommand)]
        command: manage::Backup,
    },
    /// Fails if storage has a rotation innship.toml doesn't expect, or anything else about the keys is wrong. Run it
    /// on a schedule.
    Watch,
    /// Prints the project's current signing key, for apps to pin.
    Key(manage::KeyArgs),
    /// Shows each channel's release and every published version.
    Status,
    /// Signs and notarizes for macOS.
    Macos {
        #[command(subcommand)]
        command: Macos,
    },
}

#[derive(Subcommand)]
enum Macos {
    /// Gives GitHub repositories this Mac's Developer ID certificate as secrets, each with its own random password.
    Share(certificate::Share),
    /// Imports the base64 .p12 in INNSHIP_APPLE_CERTIFICATE into a temporary keychain and prints its identity.
    Keychain,
    /// Signs an .app, .dmg or executable with hardened runtime and a secure timestamp.
    Sign {
        path: PathBuf,
        /// Defaults to INNSHIP_APPLE_IDENTITY, which innship macos keychain sets on GitHub Actions.
        #[arg(long)]
        identity: Option<String>,
        #[arg(long)]
        entitlements: Option<PathBuf>,
    },
    /// Notarizes an .app, .dmg, .pkg or .zip, then staples and checks the ticket.
    Notarize {
        path: PathBuf,
        /// Skips stapling.
        #[arg(long)]
        no_staple: bool,
    },
}

fn main() -> ExitCode {
    ui::init("innship");
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            ui::error(&error);
            ExitCode::FAILURE
        }
    }
}

struct Project {
    config: Config,
    context: Vec<u8>,
    /// The key in innship.toml, which signed the project's first releases.
    first: PublicKey,
    /// The key releases are signed with now, after any rotations.
    public: PublicKey,
    epoch: u64,
    /// The rotations in storage, when innship.toml has a backup key.
    rotations: Option<Rotations>,
    storage: Storage,
}

impl Project {
    fn open(cli: &Cli, config: Config) -> Result<Self> {
        config.name()?;
        let url = cli
            .storage
            .as_deref()
            .or(config.storage.as_deref())
            .context("set storage in innship.toml or pass --storage")?;
        config.lifetime()?;
        let context = config.context(None)?;
        let first = config.require_public_key()?;
        let storage = Storage::open(url, &config)?;
        let rotations = match config.backup_public_key()? {
            Some(backup) => Some(release::rotations(
                &storage,
                config.name()?,
                &context,
                &first,
                &backup,
                config.rotation_wait()?,
            )?),
            None => None,
        };
        let (public, epoch) = match &rotations {
            Some(rotations) => (rotations.target()?, rotations.target_epoch()),
            None => (first.clone(), 0),
        };
        Ok(Self {
            context,
            first,
            public,
            epoch,
            rotations,
            storage,
            config,
        })
    }

    fn releases(&self) -> Releases<'_> {
        Releases {
            name: self.config.name.as_deref().unwrap_or_default(),
            context: &self.context,
            public: &self.public,
            storage: &self.storage,
            includes: self.config.includes(),
            lifetime: self.config.lifetime().unwrap_or_default(),
            kept: None,
        }
    }

    fn signing_key(&self) -> Result<SecretKey> {
        self.config.signing_key(Some(&self.public))
    }

    /// Whether the release list is already signed with the current key, as it is once `innship resign` has run.
    fn resigned(&self) -> Result<bool> {
        Ok(match (self.storage.get(INDEX)?, self.storage.get(&format!("{INDEX}{SIG}"))?) {
            (Some(index), Some(signature)) => self.public.verify(&self.context, &index, &signature),
            _ => false,
        })
    }
}

fn run(cli: Cli) -> Result<()> {
    let config = Config::load(cli.config.as_deref())?;
    let every_project = matches!(
        cli.command,
        Commands::Init(_)
            | Commands::Rotate(_)
            | Commands::Breach(_)
            | Commands::Resign
            | Commands::Cosign
            | Commands::Backup { .. }
            | Commands::Watch
            | Commands::Key(_)
            | Commands::Status
            | Commands::Refresh
            | Commands::Keygen { .. }
            | Commands::Macos { .. }
    );
    let config = if every_project {
        config
    } else {
        config.select(cli.project.as_deref())?
    };
    match &cli.command {
        Commands::Keygen { out, public, content } => keygen(out.as_deref(), public.as_deref(), *content),
        Commands::ContentKey { build } => {
            let secret = Config::content_secret()?.with_context(|| format!("set {}", config::CONTENT_SECRET))?;
            let name = config.name()?;
            let build = if innship_core::valid_build_id(build) && innship_core::Version::parse(build).is_none() {
                build.clone()
            } else {
                let project = Project::open(&cli, config.clone())?;
                project
                    .releases()
                    .find(build)?
                    .build
                    .with_context(|| format!("{build} is a public release"))?
            };
            println!(
                "{}",
                innship_core::content::encode_key(&innship_core::content::content_key(&secret, name, &build))
            );
            Ok(())
        }
        Commands::Sign { files, context } => {
            let context = config.context(context.as_deref())?;
            let key = config.signing_key(config.public_key(None)?.as_ref())?;
            for file in files {
                let data = fs::read(file).with_context(|| format!("couldn't read {}", file.display()))?;
                fs::write(signature_path(file), key.sign(&context, &data))?;
                ui::done(format!("signed {}", ui::em(file.display())));
            }
            Ok(())
        }
        Commands::Verify {
            file,
            signature,
            context,
            public_key,
        } => {
            let context = config.context(context.as_deref())?;
            let public = config
                .public_key(public_key.as_deref())?
                .context("pass --public-key or set public_key in innship.toml")?;
            let sig_path = signature.clone().unwrap_or_else(|| signature_path(file));
            let data = fs::read(file).with_context(|| format!("couldn't read {}", file.display()))?;
            let sig = fs::read(&sig_path).with_context(|| format!("couldn't read {}", sig_path.display()))?;
            if !public.verify(&context, &data, &sig) {
                bail!("{} isn't signed with that key and context", file.display());
            }
            ui::done(format!("{} is signed", ui::em(file.display())));
            Ok(())
        }
        Commands::Innos { id, files, out, sign } => {
            innos::check_id(id)?;
            let key = sign.then(|| config.signing_key(None)).transpose()?;
            if files.is_empty() {
                let project = Project::open(&cli, config)?;
                let files = project.releases().app_images()?;
                if files.is_empty() {
                    bail!("there's no public release with an AppImage");
                }
                let mut list = innos::List::parse(project.storage.get(innos::LIST)?.as_deref())?;
                let count = list.add(id, &files, true, key.as_ref())?;
                project
                    .storage
                    .put(innos::LIST, Body::Bytes(&list.to_json()), "application/json", storage::POINTER)?;
                ui::done(format!("listed {count} AppImages of {}", ui::em(id)));
                if let Some(url) = &project.config.url {
                    println!("{}/{}", url.trim_end_matches('/'), innos::LIST);
                }
                return Ok(());
            }
            let out = out.as_deref().unwrap_or(Path::new(innos::LIST));
            let before = match fs::read(out) {
                Ok(bytes) => Some(bytes),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error).with_context(|| format!("couldn't read {}", out.display())),
            };
            let files = files
                .iter()
                .map(|file| Ok(release::hash(file)?.sha256))
                .collect::<Result<Vec<_>>>()?;
            let mut list = innos::List::parse(before.as_deref())?;
            let count = list.add(id, &files, false, key.as_ref())?;
            fs::write(out, list.to_json()).with_context(|| format!("couldn't write {}", out.display()))?;
            ui::done(format!("{} lists {count} AppImages of {}", ui::em(out.display()), ui::em(id)));
            Ok(())
        }
        Commands::Publish {
            version,
            channel,
            github_release,
            force,
            private,
            from,
            requires,
            meta,
            files,
        } => {
            let project = Project::open(&cli, config)?;
            let secret = project.signing_key()?;
            let releases = project.releases();
            let requires = pairs(requires, "--requires")?;
            let meta = pairs(meta, "--meta")?
                .into_iter()
                .map(|(name, value)| {
                    let value = serde_json::from_str(&value).unwrap_or(serde_json::Value::String(value));
                    (name, value)
                })
                .collect();
            let publish = Publish {
                channel: channel.as_deref(),
                from: from.as_deref(),
                requires,
                meta,
                required: project.config.assets.values().map(String::as_str).collect(),
                chunked: project.config.chunked.iter().map(String::as_str).collect(),
                force: *force,
                private: *private,
                private_channels: project.config.private_channels(),
                content_secret: Config::content_secret()?,
                github: github_release.is_some(),
                ..Publish::new(version, files)
            };
            let published = releases.publish(&publish, &secret)?;
            if let Some(tag) = github_release {
                let dir = std::env::temp_dir().join(format!("innship-publish-{}", std::process::id()));
                fs::create_dir_all(&dir)?;
                let manifest = dir.join(format!("{}-{MANIFEST}", releases.name));
                fs::write(&manifest, &published.manifest)?;
                fs::write(signature_path(&manifest), &published.signature)?;
                if from.is_some() {
                    bail!("--github-release needs the files themselves, not --from");
                }
                let mut attach: Vec<PathBuf> = files
                    .iter()
                    .filter(|file| {
                        let name = file.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                        !project.config.chunked.iter().any(|pattern| release::matches(pattern, name))
                    })
                    .cloned()
                    .collect();
                attach.extend([manifest.clone(), signature_path(&manifest)]);
                let title = format!("{} {}", releases.name, published.version);
                let attached = github::release(tag, &title, published.version.is_prerelease(), &attach);
                let _ = fs::remove_dir_all(&dir);
                attached?;
            }
            releases.finish(&published, &secret)?;
            match &published.build {
                Some(build) => ui::done(format!(
                    "published {} {} as private build {} on {}",
                    releases.name,
                    ui::em(&published.version),
                    ui::em(build),
                    ui::em(&published.channel)
                )),
                None => ui::done(format!(
                    "published {} {} on {}",
                    releases.name,
                    ui::em(&published.version),
                    ui::em(&published.channel)
                )),
            }
            if let Some(url) = &project.config.url {
                println!("{}/{}", url.trim_end_matches('/'), innship_core::channel_key(&published.channel));
            }
            Ok(())
        }
        Commands::Promote { version, to, force } => {
            let project = Project::open(&cli, config)?;
            let version = project.releases().promote(version, to, *force, &project.signing_key()?)?;
            ui::done(format!("{} is on {}", ui::em(to), ui::em(version)));
            Ok(())
        }
        Commands::Revoke { version, below } => {
            let project = Project::open(&cli, config)?;
            let secret = project.signing_key()?;
            let moved = match (version, below) {
                (_, Some(below)) => {
                    let moved = project.releases().revoke_below(below, &secret)?;
                    ui::done(format!("revoked everything below {}", ui::em(below)));
                    moved
                }
                (Some(version), None) => {
                    let moved = project.releases().revoke(version, &secret)?;
                    ui::done(format!("revoked {}", ui::em(version)));
                    moved
                }
                (None, None) => bail!("name a version or pass --below"),
            };
            for (channel, to) in moved {
                ui::done(format!("{} is on {}", ui::em(channel), ui::em(to)));
            }
            Ok(())
        }
        Commands::Delete { version } => {
            let project = Project::open(&cli, config)?;
            let moved = project.releases().delete(version, &project.signing_key()?)?;
            ui::done(format!("deleted {}", ui::em(version)));
            for (channel, to) in moved {
                ui::done(format!("{} is on {}", ui::em(channel), ui::em(to)));
            }
            Ok(())
        }
        Commands::Refresh => {
            let scope = manage::Scope::load(&cli, config)?;
            let group = scope.is_group();
            for member in scope.members {
                let project = Project::open(&cli, member)?;
                let count = project.releases().refresh(&project.signing_key()?)?;
                let label = if group { ui::label(project.config.name()?) } else { String::new() };
                ui::done(format!("{label}re-signed {count} channel pointers and the index"));
            }
            Ok(())
        }
        Commands::Init(args) => manage::init(&cli, args),
        Commands::Rotate(args) => manage::rotate(&cli, config, args),
        Commands::Breach(args) => manage::breach(&cli, config, args),
        Commands::Backup { command } => manage::backup(&cli, config, command),
        Commands::Watch => manage::watch(&cli, config),
        Commands::Key(args) => manage::key(&cli, config, args),
        Commands::Resign => {
            let scope = manage::Scope::load(&cli, config)?;
            let group = scope.is_group();
            for member in scope.members {
                let project = Project::open(&cli, member)?;
                let label = if group { ui::label(project.config.name()?) } else { String::new() };
                let rotation = project
                    .rotations
                    .as_ref()
                    .and_then(|rotations| rotations.last_key_change(&project.first));
                let Some(rotation) = rotation else {
                    match group {
                        true => continue,
                        false => bail!("there's no key rotation to re-sign for"),
                    }
                };
                if group && project.resigned()? {
                    ui::done(format!("{label}already re-signed for key epoch {}", rotation.epoch));
                    continue;
                }
                let secret = project.signing_key()?;
                let releases = Releases {
                    kept: Some(&rotation.releases),
                    ..project.releases()
                };
                let resigned = releases.resign(rotation, &secret)?;
                ui::done(format!(
                    "{label}re-signed {} releases for key epoch {}",
                    resigned.releases, rotation.epoch
                ));
                for version in &resigned.revoked {
                    ui::done(format!("{label}revoked {}, which the rotation dropped", ui::em(version)));
                }
                for (channel, to) in &resigned.moved {
                    ui::done(format!("{label}{} is on {}", ui::em(channel), ui::em(to)));
                }
                for channel in &resigned.stranded {
                    ui::warn(format!(
                        "{label}{} has no release the rotation kept, so it gets no updates until you publish to it",
                        ui::em(channel)
                    ));
                }
            }
            Ok(())
        }
        Commands::Cosign => {
            let scope = manage::Scope::load(&cli, config)?;
            let group = scope.is_group();
            let mut cosigned = 0;
            for member in scope.members {
                let project = Project::open(&cli, member)?;
                let rotations = project
                    .rotations
                    .as_ref()
                    .context("set backup_key in innship.toml to co-sign rotations")?;
                if group && project.storage.get(&release::draft_key(rotations.next))?.is_none() {
                    continue;
                }
                let rotation = project.releases().cosign(rotations, &project.config.signing_key(None)?)?;
                ui::done(format!(
                    "co-signed rotation {} of {} to the key {}",
                    rotation.epoch,
                    rotation.name,
                    ui::em(manage::fingerprint(&PublicKey::parse(&rotation.key)?))
                ));
                cosigned += 1;
            }
            if cosigned == 0 {
                bail!("there's no drafted rotation to co-sign");
            }
            Ok(())
        }
        Commands::Status => {
            let scope = manage::Scope::load(&cli, config)?;
            let group = scope.is_group();
            let spinner = ui::Progress::start(match group {
                true => format!("reading {} projects", scope.members.len()),
                false => "reading the project".into(),
            });
            let reports: Vec<Result<String>> = std::thread::scope(|threads| {
                let cli = &cli;
                let running: Vec<_> = scope
                    .members
                    .into_iter()
                    .map(|member| threads.spawn(move || status_report(cli, member, group)))
                    .collect();
                running
                    .into_iter()
                    .map(|thread| thread.join().expect("status doesn't panic"))
                    .collect()
            });
            drop(spinner);
            let reports = reports.into_iter().collect::<Result<Vec<_>>>()?;
            ui::print!("{}", reports.join("\n"));
            Ok(())
        }
        Commands::Macos { command } => {
            if !cfg!(target_os = "macos") {
                bail!("innship macos runs on macOS");
            }
            match command {
                Macos::Share(args) => certificate::share(&config.macos, args),
                Macos::Keychain => macos::keychain(),
                Macos::Sign {
                    path,
                    identity,
                    entitlements,
                } => macos::sign(path, identity.as_deref(), entitlements.as_deref()),
                Macos::Notarize { path, no_staple } => macos::notarize(path, !no_staple),
            }
        }
    }
}

fn pairs(values: &[String], flag: &str) -> Result<std::collections::BTreeMap<String, String>> {
    values
        .iter()
        .map(|pair| {
            let (name, value) = pair
                .split_once('=')
                .with_context(|| format!("{flag} takes name=value, not {pair:?}"))?;
            Ok((name.trim().to_owned(), value.trim().to_owned()))
        })
        .collect()
}

fn signature_path(file: &Path) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(SIG);
    PathBuf::from(name)
}

/// What `innship status` shows for one project.
fn status_report(cli: &Cli, member: Config, group: bool) -> Result<String> {
    let project = Project::open(cli, member)?;
    let mut out = String::new();
    if group {
        out.push_str(&format!("{}\n", ui::bold(ui::em(project.config.name()?))));
    }
    out.push_str(&project.releases().status()?);
    if let Some(rotations) = &project.rotations {
        out.push_str(&format!(
            "{} epoch {}, {}\n",
            ui::bold("signing key"),
            rotations.trusted.epoch,
            ui::em(manage::fingerprint(&rotations.trusted.key))
        ));
        if let Some(pending) = &rotations.pending {
            out.push_str(&format!(
                "{} rotation {} to {} takes effect {}; until then clients trust no signing key\n",
                ui::yellow("!"),
                pending.epoch,
                manage::fingerprint(&project.public),
                manage::describe_time(rotations.takes_effect().unwrap_or_default())
            ));
        }
    }
    Ok(out)
}

fn keygen(out: Option<&Path>, public: Option<&Path>, content: bool) -> Result<()> {
    let out = out.unwrap_or(Path::new(if content { "innship-content.key" } else { "innship.key" }));
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    if content {
        write_private(out, &innship_core::content::encode_key(&seed))?;
        ui::done(format!("wrote the content secret to {}", ui::em(out.display())));
        ui::next(format!(
            "give it to CI as {} and to your key server, and keep it out of version control",
            ui::em(config::CONTENT_SECRET)
        ));
        return Ok(());
    }
    let key = SecretKey::from_seed(seed);
    write_private(out, &key.encode())?;
    let encoded = key.public().encode();
    if let Some(public) = public {
        fs::write(public, format!("{encoded}\n"))?;
    }
    ui::done(format!("wrote the secret key to {}", ui::em(out.display())));
    ui::note("keep it out of version control");
    println!("{encoded}");
    Ok(())
}

fn write_private(out: &Path, text: &str) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(out)
        .with_context(|| format!("couldn't create {}; it mustn't exist yet", out.display()))?;
    writeln!(file, "{text}")?;
    Ok(())
}
