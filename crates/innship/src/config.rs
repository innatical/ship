use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use innship_core::{PublicKey, SecretKey};
use serde::Deserialize;

pub const SIGNING_KEY: &str = "INNSHIP_SIGNING_KEY";
pub const CONTENT_SECRET: &str = "INNSHIP_CONTENT_SECRET";

/// A project's `innship.toml`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub name: Option<String>,
    pub context: Option<String>,
    pub public_key: Option<String>,
    pub storage: Option<String>,
    pub url: Option<String>,
    #[serde(default)]
    pub s3: S3,
    #[serde(default)]
    pub assets: BTreeMap<String, String>,
    #[serde(default)]
    pub channels: BTreeMap<String, Channel>,
    #[serde(skip)]
    pub dir: PathBuf,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Channel {
    #[serde(default)]
    pub private: bool,
}

#[derive(Debug, Default, Deserialize)]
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
        Ok(config)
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
        let Some(value) = flag.or(self.public_key.as_deref()) else {
            return Ok(None);
        };
        if let Ok(key) = PublicKey::parse(value) {
            return Ok(Some(key));
        }
        let path = if flag.is_some() {
            PathBuf::from(value)
        } else {
            self.dir.join(value)
        };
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
            bail!("{SIGNING_KEY} doesn't match the public key in innship.toml");
        }
        Ok(key)
    }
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
            [s3]
            endpoint = "https://example.r2.cloudflarestorage.com"
            region = "auto"
            [assets]
            macos = "app-macos.dmg"
            [channels.testers-7f3k]
            private = true
            "#,
        )
        .unwrap();
        assert_eq!(config.context(None).unwrap(), b"app/release/v1\n");
        assert_eq!(config.context(Some("x/v1\\n")).unwrap(), b"x/v1\n");
        assert_eq!(config.assets["macos"], "app-macos.dmg");
        assert_eq!(config.private_channels(), ["testers-7f3k"]);
        assert!(toml::from_str::<Config>("nmae = 1").is_err());
    }
}
