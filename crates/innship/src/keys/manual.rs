//! For anything innship has no provider for: it says exactly what to do and waits until it's done.

use anyhow::{Result, bail};

use super::{CredentialIssuer, Credentials, Lock, Project, SecretStore, Task, Trigger, prompt};

pub struct Manual;

impl SecretStore for Manual {
    fn set(&self, name: &str, value: &str) -> Result<()> {
        prompt::show_secret(&format!("Set the CI secret {name} to:"), value)
    }

    fn describe(&self) -> String {
        "CI's secrets, by hand".into()
    }
}

impl Trigger for Manual {
    fn run(&self, task: Task) -> Result<()> {
        prompt::wait(match task {
            Task::Resign => {
                "Run `innship resign` in CI, with the new INNSHIP_SIGNING_KEY and storage credentials, and wait for it to finish."
            }
            Task::Cosign => "Run `innship cosign` in CI and wait for it to finish.",
        })
    }

    fn describe(&self) -> String {
        "a CI run you start by hand".into()
    }
}

impl CredentialIssuer for Manual {
    fn issue(&self, label: &str) -> Result<Credentials> {
        prompt::wait(&format!(
            "Make new storage credentials named {label:?} that can read and write the bucket, then paste them below."
        ))?;
        let access_key_id = prompt::hidden("Access key id:")?.trim().to_owned();
        let secret_access_key = prompt::hidden("Secret access key:")?.trim().to_owned();
        if access_key_id.is_empty() || secret_access_key.is_empty() {
            bail!("the storage credentials are empty");
        }
        Ok(Credentials {
            access_key_id,
            secret_access_key,
        })
    }

    fn revoke_others(&self, keep: &Credentials) -> Result<Vec<String>> {
        prompt::wait(&format!(
            "Revoke every storage credential CI had before, keeping only {}.",
            keep.access_key_id
        ))?;
        Ok(Vec::new())
    }

    fn describe(&self) -> String {
        "storage credentials you make by hand".into()
    }
}

/// Explains the lock rule to add, since innship can't check it.
pub struct ManualLock {
    prefix: String,
}

impl ManualLock {
    pub fn new(project: &Project) -> Self {
        Self {
            prefix: project.keys_prefix(),
        }
    }
}

impl Lock for ManualLock {
    fn ensure(&self) -> Result<()> {
        prompt::wait(&format!(
            "Protect {} in the bucket so nothing there can be deleted or replaced, such as with an R2 bucket lock rule, \
             or a policy that denies CI's credentials any write under it.",
            self.prefix
        ))
    }

    fn check(&self) -> Result<bool> {
        Ok(true)
    }

    fn describe(&self) -> String {
        format!("a protection on {} you set up by hand", self.prefix)
    }
}
