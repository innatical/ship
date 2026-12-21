//! Key management: where the signing key and storage credentials go for CI, how CI is asked to re-sign or co-sign,
//! how storage credentials are replaced, how rotations are protected in storage, and where the backup key is kept.
//! Each role has a few providers, plus `command` for anything else and `manual`, which tells you what to do and waits.

pub mod aws;
pub mod cli;
pub mod command;
pub mod file;
pub mod github;
pub mod gitlab;
pub mod keychain;
pub mod manual;
pub mod onepassword;
pub mod prompt;
pub mod r2;
pub mod sheet;

use anyhow::{Result, bail};
use innship_core::SecretKey;
use serde::Deserialize;

use crate::config::Config;

/// The `[keys]` section of `innship.toml`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Keys {
    /// Where CI reads its secrets: github, gitlab, 1password, command or manual.
    pub secrets: Option<String>,
    /// How CI is asked to run `innship resign` and `innship cosign`: github, gitlab, command, manual or none.
    pub trigger: Option<String>,
    /// How storage credentials are replaced: r2, aws, command, manual or none.
    pub storage_credentials: Option<String>,
    /// How `keys/` is protected in storage: r2, aws, manual or none.
    pub lock: Option<String>,
    /// Where the backup key is kept: 1password, keychain, file or env.
    pub backup: Option<String>,
    /// The newest rotation innship wrote. `innship watch` fails when storage has any other.
    pub epoch: Option<u64>,
    /// How long a rotation signed with only the backup key waits before clients trust the keys it names, like 3d.
    /// Apps should pass the same to the updater's rotation_wait.
    pub wait: Option<String>,
    #[serde(default)]
    pub github: GithubKeys,
    #[serde(default)]
    pub gitlab: GitlabKeys,
    #[serde(default, rename = "1password")]
    pub onepassword: OnePasswordKeys,
    #[serde(default)]
    pub command: CommandKeys,
    #[serde(default)]
    pub r2: R2Keys,
    #[serde(default)]
    pub aws: AwsKeys,
    #[serde(default)]
    pub file: FileKeys,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubKeys {
    /// `owner/repo`. Defaults to the repository `gh` finds in the current directory.
    pub repo: Option<String>,
    /// A deployment environment to keep the secrets in, so its protection rules apply.
    pub environment: Option<String>,
    /// The workflow that runs `innship resign` and `innship cosign`, given as its task input. Defaults to
    /// innship-keys.yml.
    pub workflow: Option<String>,
    /// The branch or tag to run it on. Defaults to the repository's default branch.
    #[serde(rename = "ref")]
    pub git_ref: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitlabKeys {
    /// `group/project`.
    pub project: Option<String>,
    /// The environment scope of the variables. Defaults to all environments.
    pub environment: Option<String>,
    /// The branch or tag to run the pipeline on. Defaults to the project's default branch.
    #[serde(rename = "ref")]
    pub git_ref: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnePasswordKeys {
    /// The vault CI's service account reads. Required for `secrets = "1password"`.
    pub vault: Option<String>,
    /// The item holding CI's secrets. Defaults to "<name> CI".
    pub item: Option<String>,
    /// The vault holding the backup key, which CI must never be able to read. Defaults to Private.
    pub backup_vault: Option<String>,
    /// The item holding the backup key. Defaults to "<name> backup key".
    pub backup_item: Option<String>,
    /// The 1Password account, for anyone signed in to several.
    pub account: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandKeys {
    /// Sets one CI secret. `{name}` is replaced by the secret's name and the value arrives on stdin.
    pub set_secret: Option<String>,
    /// Runs `innship $INNSHIP_TASK` in CI, resign or cosign, and exits once it has finished, non-zero if it failed.
    pub trigger: Option<String>,
    /// Makes new storage credentials and prints them as JSON: {"access_key_id": "...", "secret_access_key": "..."}.
    pub issue_credentials: Option<String>,
    /// Revokes every storage credential except the one in $INNSHIP_KEEP_ACCESS_KEY_ID.
    pub revoke_credentials: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R2Keys {
    /// The Cloudflare account id. The API token comes from CLOUDFLARE_API_TOKEN, or else from wrangler's login.
    pub account_id: Option<String>,
    /// The bucket's jurisdiction, such as eu. Defaults to default.
    pub jurisdiction: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsKeys {
    /// The IAM user CI signs in as.
    pub user: Option<String>,
    /// The aws CLI profile to run as. Defaults to the CLI's own default.
    pub profile: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileKeys {
    /// Where the encrypted backup key is kept. Defaults to ~/.innship/<name>.backup.
    pub path: Option<String>,
}

/// What a provider needs to know about the project.
#[derive(Clone, Debug)]
pub struct Project {
    pub name: String,
    /// The bucket and prefix from `storage`, when it's on S3-compatible storage.
    pub bucket: Option<String>,
    pub prefix: String,
    /// The directory holding innship.toml, which relative paths are read from.
    pub dir: std::path::PathBuf,
}

/// Where CI reads its secrets.
pub trait SecretStore {
    /// Sets `name`, such as INNSHIP_SIGNING_KEY or AWS_ACCESS_KEY_ID, to `value`, replacing any value it had.
    fn set(&self, name: &str, value: &str) -> Result<()>;
    /// Where the secrets go, for messages, such as "GitHub Actions secrets of owner/repo".
    fn describe(&self) -> String;
}

/// A job innship asks CI to run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Task {
    /// `innship resign`, with CI's new signing key.
    Resign,
    /// `innship cosign`, with CI's current signing key.
    Cosign,
}

impl Task {
    pub fn as_str(self) -> &'static str {
        match self {
            Task::Resign => "resign",
            Task::Cosign => "cosign",
        }
    }
}

/// Asks CI to run `innship resign` or `innship cosign`.
pub trait Trigger {
    /// Starts the job and returns once it has finished, failing if the job failed.
    fn run(&self, task: Task) -> Result<()>;
    fn describe(&self) -> String;
}

/// S3-compatible storage credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Credentials({})", self.access_key_id)
    }
}

/// Makes and revokes the storage credentials CI uses.
pub trait CredentialIssuer {
    /// Makes credentials that can read and write the project's storage. `label` names them where the provider
    /// shows names, so `revoke_others` can find them later.
    fn issue(&self, label: &str) -> Result<Credentials>;
    /// Revokes every credential this provider made for the project except `keep`, returning what it revoked.
    fn revoke_others(&self, keep: &Credentials) -> Result<Vec<String>>;
    fn describe(&self) -> String;
}

/// Protects the rotations under `keys/` from being deleted or replaced.
pub trait Lock {
    /// Puts the protection in place, keeping any other rules the bucket has.
    fn ensure(&self) -> Result<()>;
    /// Whether the protection is in place.
    fn check(&self) -> Result<bool>;
    fn describe(&self) -> String;
}

/// Keeps the backup key.
pub trait BackupHolder {
    /// Stores the key, replacing any key stored before.
    fn store(&self, key: &SecretKey) -> Result<()>;
    fn load(&self) -> Result<SecretKey>;
    fn describe(&self) -> String;
}

/// The secret names CI reads.
pub const SIGNING_KEY: &str = crate::config::SIGNING_KEY;
pub const ACCESS_KEY_ID: &str = "AWS_ACCESS_KEY_ID";
pub const SECRET_ACCESS_KEY: &str = "AWS_SECRET_ACCESS_KEY";

impl Project {
    pub fn from_config(config: &Config) -> Result<Self> {
        let storage = config.storage.as_deref().unwrap_or_default();
        let (bucket, prefix) = match storage.strip_prefix("s3://") {
            Some(rest) => {
                let (bucket, prefix) = rest.split_once('/').unwrap_or((rest, ""));
                (Some(bucket.to_owned()), prefix.trim_matches('/').to_owned())
            }
            None => (None, String::new()),
        };
        Ok(Self {
            name: config.name()?.to_owned(),
            bucket,
            prefix,
            dir: config.dir.clone(),
        })
    }

    /// The bucket, for providers that need one.
    pub fn bucket(&self) -> Result<&str> {
        match &self.bucket {
            Some(bucket) => Ok(bucket),
            None => bail!("storage in innship.toml isn't an s3:// bucket"),
        }
    }

    /// What every storage credential innship makes for this project is named, so it can find them to revoke.
    pub fn credential_prefix(&self) -> String {
        format!("innship {} ", self.name)
    }

    /// The object key prefix that rotations live under, ending in a slash.
    pub fn keys_prefix(&self) -> String {
        match self.prefix.as_str() {
            "" => format!("{}/", innship_core::KEYS),
            prefix => format!("{prefix}/{}/", innship_core::KEYS),
        }
    }
}

impl Keys {
    pub fn secret_store(&self, project: &Project) -> Result<Box<dyn SecretStore>> {
        Ok(match self.secrets.as_deref().unwrap_or("manual") {
            "github" => Box::new(github::Github::new(&self.github)?),
            "gitlab" => Box::new(gitlab::Gitlab::new(&self.gitlab)?),
            "1password" => Box::new(onepassword::Secrets::new(&self.onepassword, project)?),
            "command" => Box::new(command::Command::secrets(&self.command, project)?),
            "manual" => Box::new(manual::Manual),
            other => bail!("secrets = {other:?} isn't one of github, gitlab, 1password, command or manual"),
        })
    }

    /// None when no trigger is set, so innship says to run `innship resign` instead of waiting for it.
    pub fn trigger(&self, project: &Project) -> Result<Option<Box<dyn Trigger>>> {
        Ok(Some(match self.trigger.as_deref().unwrap_or("none") {
            "github" => Box::new(github::Github::new(&self.github)?),
            "gitlab" => Box::new(gitlab::Gitlab::new(&self.gitlab)?),
            "command" => Box::new(command::Command::trigger(&self.command, project)?),
            "manual" => Box::new(manual::Manual),
            "none" => return Ok(None),
            other => bail!("trigger = {other:?} isn't one of github, gitlab, command, manual or none"),
        }))
    }

    /// None when `storage_credentials = "none"`, for storage whose credentials are managed elsewhere.
    pub fn credential_issuer(&self, project: &Project) -> Result<Option<Box<dyn CredentialIssuer>>> {
        Ok(Some(match self.storage_credentials.as_deref().unwrap_or("manual") {
            "r2" => Box::new(r2::R2::new(&self.r2, project)?),
            "aws" => Box::new(aws::Aws::new(&self.aws, project)?),
            "command" => Box::new(command::Command::credentials(&self.command, project)?),
            "manual" => Box::new(manual::Manual),
            "none" => return Ok(None),
            other => bail!("storage_credentials = {other:?} isn't one of r2, aws, command, manual or none"),
        }))
    }

    /// None when `lock = "none"` or no lock is set.
    pub fn lock(&self, project: &Project) -> Result<Option<Box<dyn Lock>>> {
        Ok(Some(match self.lock.as_deref().unwrap_or("none") {
            "r2" => Box::new(r2::R2::new(&self.r2, project)?),
            "aws" => Box::new(aws::Aws::new(&self.aws, project)?),
            "manual" => Box::new(manual::ManualLock::new(project)),
            "none" => return Ok(None),
            other => bail!("lock = {other:?} isn't one of r2, aws, manual or none"),
        }))
    }

    pub fn backup_holder(&self, project: &Project) -> Result<Box<dyn BackupHolder>> {
        Ok(match self.backup.as_deref().unwrap_or("env") {
            "1password" => Box::new(onepassword::Backup::new(&self.onepassword, project)?),
            "keychain" => Box::new(keychain::Keychain::new(project)),
            "file" => Box::new(file::File::new(&self.file, project)?),
            "env" => Box::new(Env),
            other => bail!("backup = {other:?} isn't one of 1password, keychain, file or env"),
        })
    }

    /// Refuses setups where CI could read the backup key.
    pub fn check_separation(&self) -> Result<()> {
        if self.secrets.as_deref() == Some("1password") && self.backup.as_deref() == Some("1password") {
            let ci = self.onepassword.vault.as_deref();
            let backup = self
                .onepassword
                .backup_vault
                .as_deref()
                .unwrap_or(onepassword::DEFAULT_BACKUP_VAULT);
            if ci.is_some_and(|ci| ci.eq_ignore_ascii_case(backup)) {
                bail!("the backup key can't be in {backup}, the vault CI reads; set backup_vault in [keys.1password] to another vault");
            }
        }
        Ok(())
    }
}

/// The backup key from INNSHIP_BACKUP_KEY, for anyone who keeps it some other way.
pub struct Env;

impl BackupHolder for Env {
    fn store(&self, key: &SecretKey) -> Result<()> {
        prompt::show_secret(
            "Keep this backup key somewhere CI can't reach, and set it as INNSHIP_BACKUP_KEY when innship asks for it:",
            &key.encode(),
        )
    }

    fn load(&self) -> Result<SecretKey> {
        Config::backup_secret()
    }

    fn describe(&self) -> String {
        format!("the {} environment variable", crate::config::BACKUP_KEY)
    }
}
