//! 1Password: CI secrets as fields of an item in the vault CI's service account reads, and the backup key in another
//! vault. Uses the op CLI, which asks for Touch ID or the account password through the 1Password app.

use anyhow::{Context, Result, bail};
use innship_core::SecretKey;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{BackupHolder, OnePasswordKeys, Project, SecretStore, cli};

/// Where the backup key goes when backup_vault isn't set.
pub const DEFAULT_BACKUP_VAULT: &str = "Private";

const SECRET_FIELD: &str = "secret";
const PUBLIC_FIELD: &str = "public key";

/// The op CLI, signed in to one account, working on one item.
struct Op {
    program: String,
    account: Option<String>,
    vault: String,
    item: String,
}

#[derive(Deserialize)]
struct Listed {
    id: String,
    title: String,
}

struct Field<'a> {
    label: &'a str,
    value: &'a str,
    concealed: bool,
}

impl Op {
    fn new(keys: &OnePasswordKeys, vault: String, item: String) -> Self {
        Self {
            program: "op".into(),
            account: keys.account.clone(),
            vault,
            item,
        }
    }

    fn run(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<String> {
        let mut args = args.to_vec();
        if let Some(account) = &self.account {
            args.extend(["--account", account]);
        }
        cli::run(&self.program, &args, stdin)
    }

    /// The item's id and its full JSON with every value revealed, or None when the vault has no item by that name.
    fn get(&self) -> Result<Option<(String, Value)>> {
        let list = self
            .run(&["item", "list", "--vault", &self.vault, "--format", "json"], None)
            .with_context(|| format!("couldn't list the items in the 1Password vault {}", self.vault))?;
        let list: Vec<Listed> = serde_json::from_str(&list).context("op item list printed something other than items")?;
        let mut matches = list.into_iter().filter(|listed| listed.title == self.item);
        let Some(Listed { id, .. }) = matches.next() else {
            return Ok(None);
        };
        if matches.next().is_some() {
            bail!("the {} vault has several items named {:?}; keep only one", self.vault, self.item);
        }
        let item = self
            .run(&["item", "get", &id, "--vault", &self.vault, "--format", "json", "--reveal"], None)
            .with_context(|| format!("couldn't read {}", self.describe()))?;
        let item = serde_json::from_str(&item).context("op item get printed something other than an item")?;
        Ok(Some((id, item)))
    }

    /// Sets `fields` on the item, creating it as a secure note holding `note` when it doesn't exist.
    fn put(&self, note: &str, fields: &[Field]) -> Result<()> {
        match self.get()? {
            Some((id, mut item)) => {
                for field in fields {
                    set_field(&mut item, field)?;
                }
                self.run(&["item", "edit", &id, "--vault", &self.vault], Some(item.to_string().as_bytes()))
                    .with_context(|| format!("couldn't update {}", self.describe()))?;
            }
            None => {
                let mut item = json!({
                    "title": self.item,
                    "category": "SECURE_NOTE",
                    "fields": [{"id": "notesPlain", "type": "STRING", "purpose": "NOTES", "label": "notesPlain", "value": note}],
                });
                for field in fields {
                    set_field(&mut item, field)?;
                }
                self.run(&["item", "create", "--vault", &self.vault, "-"], Some(item.to_string().as_bytes()))
                    .with_context(|| format!("couldn't create {}", self.describe()))?;
            }
        }
        Ok(())
    }

    fn describe(&self) -> String {
        format!("the 1Password item {:?} in the {} vault", self.item, self.vault)
    }
}

fn set_field(item: &mut Value, field: &Field) -> Result<()> {
    if item["fields"].is_null() {
        item["fields"] = json!([]);
    }
    let Some(fields) = item["fields"].as_array_mut() else {
        bail!("the 1Password item's fields aren't a list");
    };
    let kind = if field.concealed { "CONCEALED" } else { "STRING" };
    match fields.iter_mut().find(|existing| existing["label"] == field.label) {
        Some(existing) => {
            existing["value"] = field.value.into();
            existing["type"] = kind.into();
        }
        None => fields.push(json!({
            "id": field.label.to_lowercase().replace(|c: char| !c.is_ascii_alphanumeric(), "_"),
            "type": kind,
            "label": field.label,
            "value": field.value,
        })),
    }
    Ok(())
}

fn field<'a>(item: &'a Value, label: &str) -> Option<&'a str> {
    item["fields"].as_array()?.iter().find(|field| field["label"] == label)?["value"].as_str()
}

/// CI's secrets, as concealed fields of one item.
pub struct Secrets {
    op: Op,
}

impl Secrets {
    pub fn new(keys: &OnePasswordKeys, project: &Project) -> Result<Self> {
        let Some(vault) = keys.vault.clone().filter(|vault| !vault.is_empty()) else {
            bail!("set vault in [keys.1password] in innship.toml to the vault CI's service account reads");
        };
        let item = keys.item.clone().unwrap_or_else(|| format!("{} CI", project.name));
        Ok(Self {
            op: Op::new(keys, vault, item),
        })
    }
}

impl SecretStore for Secrets {
    fn set(&self, name: &str, value: &str) -> Result<()> {
        let note = format!(
            "CI's secrets for {}, set by innship. CI reads op://{}/{}/<name>.",
            self.op.item, self.op.vault, self.op.item
        );
        self.op.put(
            &note,
            &[Field {
                label: name,
                value,
                concealed: true,
            }],
        )
    }

    fn describe(&self) -> String {
        format!(
            "{}, which CI reads as op://{}/{}/<name>",
            self.op.describe(),
            self.op.vault,
            self.op.item
        )
    }
}

/// The backup key, as a concealed field next to its public key.
pub struct Backup {
    op: Op,
}

impl Backup {
    pub fn new(keys: &OnePasswordKeys, project: &Project) -> Result<Self> {
        let vault = keys.backup_vault.clone().unwrap_or_else(|| DEFAULT_BACKUP_VAULT.to_owned());
        let item = keys.backup_item.clone().unwrap_or_else(|| format!("{} backup key", project.name));
        Ok(Self {
            op: Op::new(keys, vault, item),
        })
    }
}

impl BackupHolder for Backup {
    fn store(&self, key: &SecretKey) -> Result<()> {
        let note = "innship's backup key. Keep it out of every vault CI can read.";
        let public = key.public().encode();
        self.op.put(
            note,
            &[
                Field {
                    label: SECRET_FIELD,
                    value: &key.encode(),
                    concealed: true,
                },
                Field {
                    label: PUBLIC_FIELD,
                    value: &public,
                    concealed: false,
                },
            ],
        )
    }

    fn load(&self) -> Result<SecretKey> {
        let Some((_, item)) = self.op.get()? else {
            bail!(
                "{} doesn't exist; set backup_vault and backup_item in [keys.1password] to where the backup key is",
                self.op.describe()
            );
        };
        let Some(secret) = field(&item, SECRET_FIELD) else {
            bail!("{} has no {SECRET_FIELD:?} field", self.op.describe());
        };
        let key = SecretKey::parse(secret).with_context(|| format!("the backup key in {} is damaged", self.op.describe()))?;
        if let Some(public) = field(&item, PUBLIC_FIELD)
            && public.trim() != key.public().encode()
        {
            bail!("the backup key in {} doesn't match its {PUBLIC_FIELD:?} field", self.op.describe());
        }
        Ok(key)
    }

    fn describe(&self) -> String {
        self.op.describe()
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
    fn secrets_need_a_vault() {
        let error = Secrets::new(&OnePasswordKeys::default(), &project()).err().unwrap().to_string();
        assert!(error.contains("vault in [keys.1password]"));
    }

    #[test]
    fn sets_new_and_existing_fields() {
        let mut item = json!({"fields": [{"id": "x", "type": "STRING", "label": "A", "value": "old"}]});
        set_field(
            &mut item,
            &Field {
                label: "A",
                value: "new",
                concealed: true,
            },
        )
        .unwrap();
        set_field(
            &mut item,
            &Field {
                label: "public key",
                value: "pk",
                concealed: false,
            },
        )
        .unwrap();
        assert_eq!(
            item["fields"],
            json!([
                {"id": "x", "type": "CONCEALED", "label": "A", "value": "new"},
                {"id": "public_key", "type": "STRING", "label": "public key", "value": "pk"},
            ])
        );
    }

    #[cfg(unix)]
    mod stubbed {
        use std::{
            fs,
            os::unix::fs::PermissionsExt,
            path::{Path, PathBuf},
        };

        use super::*;

        const FAKE_OP: &str = r#"case "$*" in
  "item list"*)
    if [ -e "$D/item" ]; then echo "[{\"id\":\"abc123\",\"title\":\"$(cat "$D/title")\"}]"; else echo '[]'; fi ;;
  "item get abc123"*) cat "$D/item" ;;
  "item create"*) cat > "$D/item"; sed -n 's/.*"title":"\([^"]*\)".*/\1/p' "$D/item" > "$D/title" ;;
  "item edit abc123"*) cat > "$D/item" ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac"#;

        fn fake_op(name: &str, body: &str) -> PathBuf {
            let dir = std::env::temp_dir().join(format!("innship-1password-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let script = dir.join("op");
            fs::write(
                &script,
                format!("#!/bin/sh\nD='{}'\nprintf '%s\\n' \"$*\" >> \"$D/args\"\n{body}\n", dir.display()),
            )
            .unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
            dir
        }

        fn point_at(op: &mut Op, dir: &Path) {
            op.program = dir.join("op").to_str().unwrap().to_owned();
        }

        fn read(dir: &Path, file: &str) -> String {
            fs::read_to_string(dir.join(file)).unwrap_or_default()
        }

        #[test]
        fn creates_then_edits_the_ci_item() {
            let dir = fake_op("secrets", FAKE_OP);
            let keys = OnePasswordKeys {
                vault: Some("CI".into()),
                account: Some("team".into()),
                ..Default::default()
            };
            let mut secrets = Secrets::new(&keys, &project()).unwrap();
            point_at(&mut secrets.op, &dir);
            secrets.set("INNSHIP_SIGNING_KEY", "first").unwrap();
            secrets.set("AWS_ACCESS_KEY_ID", "id").unwrap();
            secrets.set("INNSHIP_SIGNING_KEY", "second").unwrap();
            let item: Value = serde_json::from_str(&read(&dir, "item")).unwrap();
            assert_eq!(item["title"], "app CI");
            assert_eq!(field(&item, "INNSHIP_SIGNING_KEY"), Some("second"));
            assert_eq!(field(&item, "AWS_ACCESS_KEY_ID"), Some("id"));
            assert_eq!(item["fields"].as_array().unwrap().len(), 3);
            let args = read(&dir, "args");
            assert!(args.lines().all(|line| line.ends_with("--account team")));
            assert_eq!(args.lines().filter(|line| line.starts_with("item create --vault CI -")).count(), 1);
            assert_eq!(
                args.lines().filter(|line| line.starts_with("item edit abc123 --vault CI")).count(),
                2
            );
            assert!(!args.contains("first") && !args.contains("second"));
        }

        #[test]
        fn stores_and_loads_the_backup_key() {
            let dir = fake_op("backup", FAKE_OP);
            let mut backup = Backup::new(&OnePasswordKeys::default(), &project()).unwrap();
            point_at(&mut backup.op, &dir);
            assert_eq!(backup.describe(), "the 1Password item \"app backup key\" in the Private vault");
            let key = SecretKey::from_seed([7; 32]);
            backup.store(&key).unwrap();
            assert_eq!(backup.load().unwrap().encode(), key.encode());
            assert!(!read(&dir, "args").contains(&key.encode()));
            let other = SecretKey::from_seed([8; 32]);
            backup.store(&other).unwrap();
            assert_eq!(backup.load().unwrap().encode(), other.encode());
        }

        #[test]
        fn refuses_a_key_that_doesnt_match_its_public_key() {
            let dir = fake_op("mismatch", FAKE_OP);
            let mut backup = Backup::new(&OnePasswordKeys::default(), &project()).unwrap();
            point_at(&mut backup.op, &dir);
            backup.store(&SecretKey::from_seed([7; 32])).unwrap();
            let mut item: Value = serde_json::from_str(&read(&dir, "item")).unwrap();
            set_field(
                &mut item,
                &Field {
                    label: PUBLIC_FIELD,
                    value: &SecretKey::from_seed([8; 32]).public().encode(),
                    concealed: false,
                },
            )
            .unwrap();
            fs::write(dir.join("item"), item.to_string()).unwrap();
            assert!(backup.load().unwrap_err().to_string().contains("doesn't match"));
        }

        #[test]
        fn doesnt_create_when_op_fails() {
            let dir = fake_op("signed-out", "echo '[ERROR] you are not currently signed in' >&2; exit 1");
            let keys = OnePasswordKeys {
                vault: Some("CI".into()),
                ..Default::default()
            };
            let mut secrets = Secrets::new(&keys, &project()).unwrap();
            point_at(&mut secrets.op, &dir);
            let error = format!("{:#}", secrets.set("INNSHIP_SIGNING_KEY", "s3cret").unwrap_err());
            assert!(error.contains("not currently signed in"));
            assert_eq!(read(&dir, "args").lines().count(), 1);
        }

        #[test]
        fn load_explains_a_missing_item() {
            let dir = fake_op("missing", FAKE_OP);
            let mut backup = Backup::new(&OnePasswordKeys::default(), &project()).unwrap();
            point_at(&mut backup.op, &dir);
            assert!(backup.load().unwrap_err().to_string().contains("doesn't exist"));
        }
    }
}
