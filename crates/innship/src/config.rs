use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use innship_core::{PublicKey, SecretKey};
use serde::Deserialize;

pub const SIGNING_KEY: &str = "INNSHIP_SIGNING_KEY";
pub const CONTENT_SECRET: &str = "INNSHIP_CONTENT_SECRET";
pub const BACKUP_KEY: &str = "INNSHIP_BACKUP_KEY";

/// A project's `innship.toml`, or one holding several projects that share its keys.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub name: Option<String>,
    /// Several projects that share this file's keys and settings. Each is published on its own, under
    /// `<storage>/<id>`, while key commands act on all of them at once.
    #[serde(default)]
    pub projects: BTreeMap<String, ProjectConfig>,
    pub context: Option<String>,
    pub public_key: Option<String>,
    /// The backup public key, which can rotate the signing key.
    pub backup_key: Option<String>,
    pub storage: Option<String>,
    /// How long pointers and the index stay trustworthy, like "30d" or "12h".
    pub lifetime: Option<String>,
    pub url: Option<String>,
    #[serde(default)]
    pub s3: S3,
    #[serde(default)]
    pub assets: BTreeMap<String, String>,
    /// Files whose names match one of these, where `*` matches anything, are stored as chunks shared between
    /// releases, so clients download only what changed.
    #[serde(default)]
    pub chunked: Vec<String>,
    #[serde(default)]
    pub channels: BTreeMap<String, Channel>,
    #[serde(default)]
    pub keys: crate::keys::Keys,
    #[serde(default)]
    pub macos: crate::certificate::Macos,
    #[serde(skip)]
    pub dir: PathBuf,
    /// The file this was read from, if any.
    #[serde(skip)]
    pub path: Option<PathBuf>,
    /// Which of the file's `[projects]` this is, once one is picked.
    #[serde(skip)]
    pub project: Option<String>,
}

/// One of the projects in an innship.toml that holds several. Anything it doesn't set comes from the top of the file.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    /// Defaults to the project's id.
    pub name: Option<String>,
    /// Defaults to `<name>/v1\n`.
    pub context: Option<String>,
    /// Defaults to `<storage>/<id>`.
    pub storage: Option<String>,
    /// Defaults to `<url>/<id>`.
    pub url: Option<String>,
    pub lifetime: Option<String>,
    #[serde(default)]
    pub assets: BTreeMap<String, String>,
    #[serde(default)]
    pub chunked: Vec<String>,
    #[serde(default)]
    pub channels: BTreeMap<String, Channel>,
    /// The newest rotation innship wrote for this project. `innship watch` fails when storage has any other.
    pub epoch: Option<u64>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Channel {
    #[serde(default)]
    pub private: bool,
    /// Channels whose releases this one takes too, when they're newer.
    #[serde(default)]
    pub includes: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3 {
    pub endpoint: Option<String>,
    pub region: Option<String>,
    pub path_style: Option<bool>,
}

impl Config {
    /// Reads `path`, or `innship.toml` in the current directory if it's there.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let path = match path {
            Some(path) => path.to_owned(),
            None if Path::new("innship.toml").exists() => PathBuf::from("innship.toml"),
            None => return Ok(Self::default()),
        };
        let text = std::fs::read_to_string(&path).with_context(|| format!("couldn't read {}", path.display()))?;
        let mut config: Self = toml::from_str(&text).with_context(|| format!("{} isn't valid", path.display()))?;
        config.dir = path.parent().map(Path::to_owned).unwrap_or_default();
        config.path = Some(path);
        Ok(config)
    }

    /// Reads the TOML text of a config that hasn't been written yet, as if it were at `path`.
    pub fn parse(text: &str, path: &Path) -> Result<Self> {
        let mut config: Self = toml::from_str(text).with_context(|| format!("{} isn't valid", path.display()))?;
        config.dir = path.parent().map(Path::to_owned).unwrap_or_default();
        config.path = Some(path.to_owned());
        Ok(config)
    }

    /// The project `id` picks, or the only one, as a config of its own. A file without `[projects]` is one project.
    pub fn select(self, id: Option<&str>) -> Result<Self> {
        if self.projects.is_empty() {
            if let Some(id) = id {
                bail!("innship.toml has no [projects], so there's no project {id:?}");
            }
            return Ok(self);
        }
        match id {
            Some(id) => self.resolve(id),
            None if self.projects.len() == 1 => {
                let id = self.projects.keys().next().expect("one project").clone();
                self.resolve(&id)
            }
            None => {
                let ids: Vec<&str> = self.projects.keys().map(String::as_str).collect();
                bail!("pick a project with --project: {}", ids.join(", "))
            }
        }
    }

    /// Every project in the file, each as a config of its own.
    pub fn every_project(&self) -> Result<Vec<Self>> {
        if self.projects.is_empty() {
            return Ok(vec![self.clone()]);
        }
        self.projects.keys().map(|id| self.resolve(id)).collect()
    }

    fn resolve(&self, id: &str) -> Result<Self> {
        let Some(project) = self.projects.get(id) else {
            let ids: Vec<&str> = self.projects.keys().map(String::as_str).collect();
            bail!("innship.toml has no project {id:?}; it has {}", ids.join(", "));
        };
        let under = |base: &Option<String>| base.as_ref().map(|base| format!("{}/{id}", base.trim_end_matches('/')));
        let name = project.name.clone().unwrap_or_else(|| id.to_owned());
        let mut assets = self.assets.clone();
        assets.extend(project.assets.clone());
        let mut chunked = self.chunked.clone();
        chunked.extend(project.chunked.clone());
        let mut channels = self.channels.clone();
        channels.extend(project.channels.clone());
        let mut keys = self.keys.clone();
        keys.epoch = project.epoch;
        Ok(Self {
            context: Some(project.context.clone().unwrap_or_else(|| format!("{name}/v1\n"))),
            name: Some(name),
            projects: BTreeMap::new(),
            storage: project.storage.clone().or_else(|| under(&self.storage)),
            url: project.url.clone().or_else(|| under(&self.url)),
            lifetime: project.lifetime.clone().or_else(|| self.lifetime.clone()),
            assets,
            chunked,
            channels,
            keys,
            project: Some(id.to_owned()),
            ..self.clone()
        })
    }

    pub fn name(&self) -> Result<&str> {
        self.name.as_deref().context("set name in innship.toml")
    }

    /// The signing context, from `--context` or innship.toml. A literal `\n` in a flag is read as a newline.
    pub fn context(&self, flag: Option<&str>) -> Result<Vec<u8>> {
        let context = match flag {
            Some(flag) => flag.replace("\\n", "\n"),
            None => self.context.clone().context("set context in innship.toml or pass --context")?,
        };
        if context.is_empty() {
            bail!("the signing context is empty");
        }
        Ok(context.into_bytes())
    }

    /// The public key from `flag` or innship.toml, given either as base64 or as a path to a file holding it.
    pub fn public_key(&self, flag: Option<&str>) -> Result<Option<PublicKey>> {
        self.key_from(flag.or(self.public_key.as_deref()), flag.is_some())
    }

    pub fn backup_public_key(&self) -> Result<Option<PublicKey>> {
        self.key_from(self.backup_key.as_deref(), false)
    }

    fn key_from(&self, value: Option<&str>, from_flag: bool) -> Result<Option<PublicKey>> {
        let Some(value) = value else {
            return Ok(None);
        };
        if let Ok(key) = PublicKey::parse(value) {
            return Ok(Some(key));
        }
        let path = if from_flag { PathBuf::from(value) } else { self.dir.join(value) };
        let text = std::fs::read_to_string(&path).with_context(|| format!("couldn't read the public key at {}", path.display()))?;
        Ok(Some(
            PublicKey::parse(&text).with_context(|| format!("{} isn't a public key", path.display()))?,
        ))
    }

    pub fn require_public_key(&self) -> Result<PublicKey> {
        self.public_key(None)?.context("set public_key in innship.toml")
    }

    /// The channels whose releases are private builds.
    pub fn private_channels(&self) -> Vec<&str> {
        self.channels
            .iter()
            .filter(|(_, c)| c.private)
            .map(|(name, _)| name.as_str())
            .collect()
    }

    /// For each channel, the channels it includes.
    pub fn includes(&self) -> BTreeMap<String, Vec<String>> {
        self.channels
            .iter()
            .filter(|(_, c)| !c.includes.is_empty())
            .map(|(name, c)| (name.clone(), c.includes.clone()))
            .collect()
    }

    /// The lifetime in seconds.
    pub fn lifetime(&self) -> Result<Option<u64>> {
        let Some(text) = self.lifetime.as_deref() else {
            return Ok(None);
        };
        let lifetime = parse_duration("lifetime", text)?;
        if lifetime == 0 {
            bail!("lifetime can't be zero");
        }
        Ok(Some(lifetime))
    }

    /// How long a rotation signed with only the backup key waits before clients trust it, in seconds.
    pub fn rotation_wait(&self) -> Result<u64> {
        match self.keys.wait.as_deref() {
            Some(text) => parse_duration("wait", text),
            None => Ok(innship_core::ROTATION_WAIT),
        }
    }

    /// The backup signing key from the environment.
    pub fn backup_secret() -> Result<SecretKey> {
        let text = std::env::var(BACKUP_KEY).ok().filter(|v| !v.trim().is_empty());
        Ok(SecretKey::parse(
            &text.with_context(|| format!("set {BACKUP_KEY} to the backup key"))?,
        )?)
    }

    /// The content secret from the environment, if it's set.
    pub fn content_secret() -> Result<Option<[u8; 32]>> {
        match std::env::var(CONTENT_SECRET).ok().filter(|v| !v.trim().is_empty()) {
            None => Ok(None),
            Some(text) => Ok(Some(
                innship_core::content::decode_key(&text).with_context(|| format!("{CONTENT_SECRET} isn't 32 bytes in base64url"))?,
            )),
        }
    }

    /// The signing key from the environment, checked against the configured public key when there is one.
    pub fn signing_key(&self, public: Option<&PublicKey>) -> Result<SecretKey> {
        let text = std::env::var(SIGNING_KEY).ok().filter(|v| !v.trim().is_empty());
        let key = SecretKey::parse(&text.with_context(|| format!("set {SIGNING_KEY} to the signing key"))?)?;
        if let Some(public) = public
            && key.public() != *public
        {
            bail!("{SIGNING_KEY} isn't the project's current signing key");
        }
        Ok(key)
    }
}

/// Seconds from text like 30d, 12h or 600.
pub fn parse_duration(field: &str, text: &str) -> Result<u64> {
    let text = text.trim();
    let (number, unit) = text.split_at(text.find(|c: char| !c.is_ascii_digit()).unwrap_or(text.len()));
    let number: u64 = number
        .parse()
        .with_context(|| format!("{field} {text:?} should look like 3d or 12h"))?;
    let unit = match unit {
        "d" => 86_400,
        "h" => 3_600,
        "m" => 60,
        "" | "s" => 1,
        _ => bail!("{field} {text:?} should look like 3d or 12h"),
    };
    Ok(number * unit)
}

/// Changes `path` in place, keeping its comments and layout. A missing file starts empty.
pub fn edit(path: &Path, change: impl FnOnce(&mut toml_edit::DocumentMut)) -> Result<()> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error).with_context(|| format!("couldn't read {}", path.display())),
    };
    let mut document: toml_edit::DocumentMut = text.parse().with_context(|| format!("{} isn't valid", path.display()))?;
    change(&mut document);
    let temporary = path.with_extension("toml.new");
    std::fs::write(&temporary, document.to_string()).with_context(|| format!("couldn't write {}", temporary.display()))?;
    std::fs::rename(&temporary, path).with_context(|| format!("couldn't write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_full_config() {
        let config: Config = toml::from_str(
            r#"
            name = "app"
            context = "app/release/v1\n"
            storage = "s3://bucket/app"
            url = "https://cdn.example.com/app"
            lifetime = "30d"
            [s3]
            endpoint = "https://example.r2.cloudflarestorage.com"
            region = "auto"
            [assets]
            macos = "app-macos.dmg"
            [channels.testers-7f3k]
            private = true
            [channels.beta]
            includes = ["stable"]
            "#,
        )
        .unwrap();
        assert_eq!(config.context(None).unwrap(), b"app/release/v1\n");
        assert_eq!(config.context(Some("x/v1\\n")).unwrap(), b"x/v1\n");
        assert_eq!(config.assets["macos"], "app-macos.dmg");
        assert_eq!(config.private_channels(), ["testers-7f3k"]);
        assert_eq!(config.includes()["beta"], ["stable"]);
        assert_eq!(config.lifetime().unwrap(), Some(30 * 86_400));
        for bad in ["30", "d", "0d", "3w"] {
            let config = Config {
                lifetime: Some(bad.into()),
                ..Config::default()
            };
            assert_eq!(config.lifetime().is_ok(), bad == "30", "{bad}");
        }
        assert!(toml::from_str::<Config>("nmae = 1").is_err());
    }

    #[test]
    fn splits_a_file_into_projects() {
        let config: Config = toml::from_str(
            r#"
            name = "suite"
            storage = "s3://bucket/suite/"
            url = "https://cdn.example.com/suite"
            lifetime = "30d"
            [assets]
            linux = "suite-linux"
            [channels.beta]
            includes = ["stable"]
            [projects.app]
            epoch = 2
            [projects.app.assets]
            macos = "app-macos.dmg"
            [projects.tools]
            name = "suite-tools"
            storage = "s3://other/tools"
            lifetime = "12h"
            "#,
        )
        .unwrap();
        let app = config.clone().select(Some("app")).unwrap();
        assert_eq!(app.name().unwrap(), "app");
        assert_eq!(app.context(None).unwrap(), b"app/v1\n");
        assert_eq!(app.storage.as_deref(), Some("s3://bucket/suite/app"));
        assert_eq!(app.url.as_deref(), Some("https://cdn.example.com/suite/app"));
        assert_eq!(app.lifetime().unwrap(), Some(30 * 86_400));
        assert_eq!(app.assets.len(), 2);
        assert_eq!(app.includes()["beta"], ["stable"]);
        assert_eq!(app.keys.epoch, Some(2));
        assert_eq!(app.project.as_deref(), Some("app"));
        let tools = config.clone().select(Some("tools")).unwrap();
        assert_eq!(tools.context(None).unwrap(), b"suite-tools/v1\n");
        assert_eq!(tools.storage.as_deref(), Some("s3://other/tools"));
        assert_eq!(tools.lifetime().unwrap(), Some(12 * 3600));
        assert_eq!(tools.keys.epoch, None);
        let every: Vec<_> = config.every_project().unwrap().into_iter().map(|p| p.name.unwrap()).collect();
        assert_eq!(every, ["app", "suite-tools"]);
        assert!(
            config
                .clone()
                .select(None)
                .unwrap_err()
                .to_string()
                .contains("--project: app, tools")
        );
        assert!(config.select(Some("nope")).is_err());
        let single = Config::default();
        assert!(single.clone().select(None).unwrap().project.is_none());
        assert!(single.select(Some("app")).is_err());
    }
}
