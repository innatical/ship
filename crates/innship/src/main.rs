mod config;
mod github;
mod macos;
mod release;
mod storage;

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use innship_core::{MANIFEST, SIG, SecretKey};

use crate::{
    config::Config,
    release::{Publish, Releases},
    storage::Storage,
};

/// Sign, publish, promote and revoke releases of self-updating apps, and sign and notarize them for macOS.
#[derive(Parser)]
#[command(name = "innship", version)]
struct Cli {
    /// The project's config. Defaults to innship.toml in the current directory.
    #[arg(long, global = true, env = "INNSHIP_CONFIG")]
    config: Option<PathBuf>,
    /// Where releases are kept, as s3://bucket/prefix or file:///dir. Overrides storage in innship.toml.
    #[arg(long, global = true, env = "INNSHIP_STORAGE")]
    storage: Option<String>,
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
        #[arg(required = true)]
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
    Revoke { version: String },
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
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("innship: {error:#}");
            ExitCode::FAILURE
        }
    }
}

struct Project {
    config: Config,
    context: Vec<u8>,
    public: innship_core::PublicKey,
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
        Ok(Self {
            context: config.context(None)?,
            public: config.require_public_key()?,
            storage: Storage::open(url, &config)?,
            config,
        })
    }

    fn releases(&self) -> Releases<'_> {
        Releases {
            name: self.config.name.as_deref().unwrap_or_default(),
            context: &self.context,
            public: &self.public,
            storage: &self.storage,
        }
    }

    fn signing_key(&self) -> Result<SecretKey> {
        self.config.signing_key(Some(&self.public))
    }
}

fn run(cli: Cli) -> Result<()> {
    let config = Config::load(cli.config.as_deref())?;
    match &cli.command {
        Commands::Keygen { out, public, content } => keygen(out.as_deref(), public.as_deref(), *content),
        Commands::ContentKey { build } => {
            let secret = Config::content_secret()?.with_context(|| format!("set {}", config::CONTENT_SECRET))?;
            let name = config.name()?;
            let build = if innship_core::valid_build_id(build) && innship_core::Version::parse(build).is_none() {
                build.clone()
            } else {
                let project = Project::open(&cli, Config::load(cli.config.as_deref())?)?;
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
                eprintln!("signed {}", file.display());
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
            eprintln!("{} is signed", file.display());
            Ok(())
        }
        Commands::Publish {
            version,
            channel,
            github_release,
            force,
            private,
            files,
        } => {
            let project = Project::open(&cli, config)?;
            let secret = project.signing_key()?;
            let releases = project.releases();
            let publish = Publish {
                channel: channel.as_deref(),
                required: project.config.assets.values().map(String::as_str).collect(),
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
                let manifest = dir.join(MANIFEST);
                fs::write(&manifest, &published.manifest)?;
                fs::write(signature_path(&manifest), &published.signature)?;
                let mut attach = files.clone();
                attach.extend([manifest.clone(), signature_path(&manifest)]);
                let title = format!("{} {}", releases.name, published.version);
                let attached = github::release(tag, &title, published.version.is_prerelease(), &attach);
                let _ = fs::remove_dir_all(&dir);
                attached?;
            }
            releases.finish(&published, &secret)?;
            match &published.build {
                Some(build) => println!(
                    "published {} {} as private build {build} on {}",
                    releases.name, published.version, published.channel
                ),
                None => println!("published {} {} on {}", releases.name, published.version, published.channel),
            }
            if let Some(url) = &project.config.url {
                println!("{}/{}", url.trim_end_matches('/'), innship_core::channel_key(&published.channel));
            }
            Ok(())
        }
        Commands::Promote { version, to, force } => {
            let project = Project::open(&cli, config)?;
            let version = project.releases().promote(version, to, *force, &project.signing_key()?)?;
            println!("{to} is on {version}");
            Ok(())
        }
        Commands::Revoke { version } => {
            let project = Project::open(&cli, config)?;
            let moved = project.releases().revoke(version, &project.signing_key()?)?;
            println!("revoked {version}");
            for (channel, to) in moved {
                println!("{channel} is back on {to}");
            }
            Ok(())
        }
        Commands::Status => {
            let project = Project::open(&cli, config)?;
            print!("{}", project.releases().status()?);
            Ok(())
        }
        Commands::Macos { command } => {
            if !cfg!(target_os = "macos") {
                bail!("innship macos runs on macOS");
            }
            match command {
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

fn signature_path(file: &Path) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(SIG);
    PathBuf::from(name)
}

fn keygen(out: Option<&Path>, public: Option<&Path>, content: bool) -> Result<()> {
    let out = out.unwrap_or(Path::new(if content { "innship-content.key" } else { "innship.key" }));
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    if content {
        write_private(out, &innship_core::content::encode_key(&seed))?;
        eprintln!(
            "wrote the content secret to {}; give it to {} in CI and to your key server, and keep it out of version control",
            out.display(),
            config::CONTENT_SECRET
        );
        return Ok(());
    }
    let key = SecretKey::from_seed(seed);
    write_private(out, &key.encode())?;
    let encoded = key.public().encode();
    if let Some(public) = public {
        fs::write(public, format!("{encoded}\n"))?;
    }
    eprintln!("wrote the secret key to {}; keep it out of version control", out.display());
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
