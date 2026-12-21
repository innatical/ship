//! Shell commands from innship.toml, for any CI, secret manager or storage innship has no provider for.

use std::process::Stdio;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use super::{CommandKeys, CredentialIssuer, Credentials, Project, SecretStore, Task, Trigger, cli};

pub struct Command {
    project: String,
    set_secret: Option<String>,
    trigger: Option<String>,
    issue_credentials: Option<String>,
    revoke_credentials: Option<String>,
}

#[derive(Deserialize)]
struct Issued {
    access_key_id: String,
    secret_access_key: String,
}

impl Command {
    pub fn secrets(keys: &CommandKeys, project: &Project) -> Result<Self> {
        Self::needing(keys, project, keys.set_secret.as_deref(), "set_secret")
    }

    pub fn trigger(keys: &CommandKeys, project: &Project) -> Result<Self> {
        Self::needing(keys, project, keys.trigger.as_deref(), "trigger")
    }

    pub fn credentials(keys: &CommandKeys, project: &Project) -> Result<Self> {
        Self::needing(keys, project, keys.issue_credentials.as_deref(), "issue_credentials")
    }

    fn needing(keys: &CommandKeys, project: &Project, command: Option<&str>, key: &str) -> Result<Self> {
        if command.is_none_or(|command| command.trim().is_empty()) {
            bail!("set {key} in [keys.command] in innship.toml to the command to run");
        }
        Ok(Self {
            project: project.name.clone(),
            set_secret: keys.set_secret.clone(),
            trigger: keys.trigger.clone(),
            issue_credentials: keys.issue_credentials.clone(),
            revoke_credentials: keys.revoke_credentials.clone(),
        })
    }

    fn shell(&self, script: &str) -> std::process::Command {
        let mut command = cli::shell(script);
        command.env("INNSHIP_PROJECT", &self.project);
        command
    }

    /// Runs `command` and returns its stdout, letting its stderr through. Never echoes stdout, which may hold a secret.
    fn capture(mut command: std::process::Command, key: &str) -> Result<String> {
        let output = command
            .stdin(Stdio::null())
            .stderr(Stdio::inherit())
            .output()
            .with_context(|| format!("couldn't run the {key} command"))?;
        if !output.status.success() {
            bail!("the {key} command in [keys.command] failed ({})", output.status);
        }
        String::from_utf8(output.stdout).with_context(|| format!("the {key} command printed something other than text"))
    }
}

fn script<'a>(script: &'a Option<String>, key: &str) -> Result<&'a str> {
    match script {
        Some(script) => Ok(script),
        None => bail!("set {key} in [keys.command] in innship.toml to the command to run"),
    }
}

impl SecretStore for Command {
    fn set(&self, name: &str, value: &str) -> Result<()> {
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') {
            bail!("{name:?} isn't a secret name innship would pass to set_secret");
        }
        let mut command = self.shell(&script(&self.set_secret, "set_secret")?.replace("{name}", name));
        command.env("INNSHIP_SECRET_NAME", name);
        cli::run_with(&mut command, "the set_secret command", Some(value.as_bytes()))?;
        Ok(())
    }

    fn describe(&self) -> String {
        "CI's secrets, through the set_secret command".into()
    }
}

impl Trigger for Command {
    fn run(&self, task: Task) -> Result<()> {
        let status = self
            .shell(script(&self.trigger, "trigger")?)
            .env("INNSHIP_TASK", task.as_str())
            .status()
            .context("couldn't run the trigger command")?;
        if !status.success() {
            bail!("the trigger command in [keys.command] failed ({status})");
        }
        Ok(())
    }

    fn describe(&self) -> String {
        "a CI run started by the trigger command".into()
    }
}

impl CredentialIssuer for Command {
    fn issue(&self, label: &str) -> Result<Credentials> {
        let mut command = self.shell(script(&self.issue_credentials, "issue_credentials")?);
        command.env("INNSHIP_CREDENTIALS_LABEL", label);
        let output = Self::capture(command, "issue_credentials")?;
        let Ok(Issued {
            access_key_id,
            secret_access_key,
        }) = serde_json::from_str(&output)
        else {
            bail!("the issue_credentials command didn't print {{\"access_key_id\": \"...\", \"secret_access_key\": \"...\"}}");
        };
        if access_key_id.trim().is_empty() || secret_access_key.trim().is_empty() {
            bail!("the issue_credentials command printed empty credentials");
        }
        Ok(Credentials {
            access_key_id: access_key_id.trim().to_owned(),
            secret_access_key: secret_access_key.trim().to_owned(),
        })
    }

    fn revoke_others(&self, keep: &Credentials) -> Result<Vec<String>> {
        let Some(script) = &self.revoke_credentials else {
            eprintln!(
                "warning: revoke_credentials isn't set in [keys.command], so storage credentials other than {} weren't revoked",
                keep.access_key_id
            );
            return Ok(Vec::new());
        };
        let mut command = self.shell(script);
        command.env("INNSHIP_KEEP_ACCESS_KEY_ID", &keep.access_key_id);
        let output = Self::capture(command, "revoke_credentials")?;
        Ok(output
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect())
    }

    fn describe(&self) -> String {
        "storage credentials from the issue_credentials command".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project() -> Project {
        Project {
            name: "app".into(),
            bucket: None,
            prefix: String::new(),
            dir: ".".into(),
        }
    }

    #[test]
    fn each_role_needs_its_own_command() {
        let keys = CommandKeys {
            trigger: Some("true".into()),
            ..Default::default()
        };
        assert!(Command::trigger(&keys, &project()).is_ok());
        let error = Command::secrets(&keys, &project()).err().unwrap().to_string();
        assert!(error.contains("set_secret in [keys.command]"));
        let error = Command::credentials(&keys, &project()).err().unwrap().to_string();
        assert!(error.contains("issue_credentials in [keys.command]"));
    }

    #[cfg(unix)]
    mod shell {
        use std::fs;

        use super::*;

        fn temp(name: &str) -> std::path::PathBuf {
            let dir = std::env::temp_dir().join(format!("innship-command-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            dir
        }

        #[test]
        fn sets_secrets_on_stdin() {
            let dir = temp("set");
            let keys = CommandKeys {
                set_secret: Some(format!(
                    "printf '%s %s %s ' {{name}} \"$INNSHIP_SECRET_NAME\" \"$INNSHIP_PROJECT\" > '{0}/out'; cat >> '{0}/out'",
                    dir.display()
                )),
                ..Default::default()
            };
            let command = Command::secrets(&keys, &project()).unwrap();
            command.set("INNSHIP_SIGNING_KEY", "s3cret").unwrap();
            let out = fs::read_to_string(dir.join("out")).unwrap();
            assert_eq!(out, "INNSHIP_SIGNING_KEY INNSHIP_SIGNING_KEY app s3cret");
            assert!(command.set("A; rm -rf /", "x").is_err());
            assert!(command.set("lower", "x").is_err());
        }

        #[test]
        fn trigger_fails_on_a_non_zero_exit() {
            let keys = CommandKeys {
                trigger: Some("exit 3".into()),
                ..Default::default()
            };
            let error = Command::trigger(&keys, &project())
                .unwrap()
                .run(Task::Resign)
                .unwrap_err()
                .to_string();
            assert!(error.starts_with("the trigger command in [keys.command] failed"));
            let keys = CommandKeys {
                trigger: Some("test \"$INNSHIP_PROJECT\" = app && test \"$INNSHIP_TASK\" = cosign".into()),
                ..Default::default()
            };
            Command::trigger(&keys, &project()).unwrap().run(Task::Cosign).unwrap();
        }

        #[test]
        fn issues_and_revokes_credentials() {
            let keys = CommandKeys {
                issue_credentials: Some(
                    r#"printf '{"access_key_id": "%s", "secret_access_key": "s3cret"}' "$INNSHIP_CREDENTIALS_LABEL""#.into(),
                ),
                revoke_credentials: Some(r#"echo old1; echo; echo "not-$INNSHIP_KEEP_ACCESS_KEY_ID""#.into()),
                ..Default::default()
            };
            let command = Command::credentials(&keys, &project()).unwrap();
            let credentials = command.issue("innship app 1").unwrap();
            assert_eq!(credentials.access_key_id, "innship app 1");
            assert_eq!(credentials.secret_access_key, "s3cret");
            assert_eq!(command.revoke_others(&credentials).unwrap(), ["old1", "not-innship app 1"]);
        }

        #[test]
        fn never_echoes_bad_credentials_output() {
            let keys = CommandKeys {
                issue_credentials: Some("echo '{\"secret_access_key\": \"s3cret\"}'".into()),
                ..Default::default()
            };
            let command = Command::credentials(&keys, &project()).unwrap();
            let error = format!("{:#}", command.issue("label").unwrap_err());
            assert!(!error.contains("s3cret"));
            assert!(
                command
                    .revoke_others(&Credentials {
                        access_key_id: "id".into(),
                        secret_access_key: "x".into(),
                    })
                    .unwrap()
                    .is_empty()
            );
        }
    }
}
