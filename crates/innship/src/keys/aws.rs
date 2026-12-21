//! AWS: IAM access keys for the CI user, and a policy that denies it writes under keys/. Uses the aws CLI.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use super::{AwsKeys, CredentialIssuer, Credentials, Lock, Project, cli};

const DENIED: [&str; 6] = [
    "s3:PutObject",
    "s3:DeleteObject",
    "s3:DeleteObjectVersion",
    "s3:PutObjectRetention",
    "s3:PutObjectLegalHold",
    "s3:PutObjectAcl",
];

pub struct Aws {
    program: String,
    user: String,
    profile: Option<String>,
    project: Project,
}

impl Aws {
    pub fn new(keys: &AwsKeys, project: &Project) -> Result<Self> {
        let Some(user) = keys.user.clone().filter(|user| !user.is_empty()) else {
            bail!("set user in [keys.aws] to the IAM user CI signs in as");
        };
        Ok(Self {
            program: "aws".into(),
            user,
            profile: keys.profile.clone(),
            project: project.clone(),
        })
    }

    fn run(&self, args: &[&str]) -> Result<String> {
        let mut all = args.to_vec();
        all.extend(["--output", "json"]);
        if let Some(profile) = &self.profile {
            all.extend(["--profile", profile]);
        }
        cli::run(&self.program, &all, None)
    }

    fn json(&self, args: &[&str]) -> Result<Value> {
        let output = self.run(args)?;
        serde_json::from_str(&output).with_context(|| format!("aws {} printed something that isn't JSON", args[..2].join(" ")))
    }

    fn keys(&self) -> Result<Vec<(String, String)>> {
        let listed = self.json(&["iam", "list-access-keys", "--user-name", &self.user])?;
        let mut keys: Vec<(String, String)> = listed["AccessKeyMetadata"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|key| {
                Some((
                    key["AccessKeyId"].as_str()?.to_owned(),
                    key["CreateDate"].as_str().unwrap_or_default().to_owned(),
                ))
            })
            .collect();
        keys.sort_by(|a, b| a.1.cmp(&b.1));
        Ok(keys)
    }

    fn delete(&self, id: &str) -> Result<()> {
        self.run(&["iam", "delete-access-key", "--user-name", &self.user, "--access-key-id", id])?;
        Ok(())
    }

    fn resource(&self) -> Result<String> {
        Ok(format!("arn:aws:s3:::{}/{}*", self.project.bucket()?, self.project.keys_prefix()))
    }

    fn statement(&self) -> Result<Value> {
        Ok(json!({
            "Sid": "InnshipProtectKeys",
            "Effect": "Deny",
            "Action": DENIED,
            "Resource": self.resource()?,
        }))
    }
}

impl CredentialIssuer for Aws {
    fn issue(&self, _label: &str) -> Result<Credentials> {
        let keys = self.keys()?;
        if keys.len() >= 2 {
            let (oldest, _) = &keys[0];
            eprintln!(
                "{} already has two access keys, so innship is deleting the older one, {oldest}, which this replaces.",
                self.user
            );
            self.delete(oldest)?;
        }
        let created = self.json(&["iam", "create-access-key", "--user-name", &self.user])?;
        let key = &created["AccessKey"];
        let (Some(id), Some(secret)) = (key["AccessKeyId"].as_str(), key["SecretAccessKey"].as_str()) else {
            bail!("aws iam create-access-key didn't print an AccessKeyId and SecretAccessKey");
        };
        Ok(Credentials {
            access_key_id: id.to_owned(),
            secret_access_key: secret.to_owned(),
        })
    }

    fn revoke_others(&self, keep: &Credentials) -> Result<Vec<String>> {
        let mut revoked = Vec::new();
        for (id, _) in self.keys()? {
            if id != keep.access_key_id {
                self.delete(&id)?;
                revoked.push(id);
            }
        }
        Ok(revoked)
    }

    fn describe(&self) -> String {
        format!("access keys of the IAM user {}", self.user)
    }
}

impl Aws {
    /// Each project's policy has its own name, so projects sharing a user keep each other's.
    fn policy(&self) -> String {
        format!("innship-protect-keys-{}", self.project.name)
    }
}

impl Lock for Aws {
    fn ensure(&self) -> Result<()> {
        let policy = self.policy();
        let document = json!({"Version": "2012-10-17", "Statement": [self.statement()?]}).to_string();
        self.run(&[
            "iam",
            "put-user-policy",
            "--user-name",
            &self.user,
            "--policy-name",
            &policy,
            "--policy-document",
            &document,
        ])?;
        Ok(())
    }

    fn check(&self) -> Result<bool> {
        let output = match self.run(&["iam", "get-user-policy", "--user-name", &self.user, "--policy-name", &self.policy()]) {
            Ok(output) => output,
            Err(error) if error.to_string().contains("NoSuchEntity") => return Ok(false),
            Err(error) => return Err(error),
        };
        let policy: Value = serde_json::from_str(&output).context("aws iam get-user-policy printed something that isn't JSON")?;
        let document = match &policy["PolicyDocument"] {
            Value::String(encoded) => serde_json::from_str(&percent_decode(encoded)).context("the policy document isn't JSON")?,
            document => document.clone(),
        };
        let resource = self.resource()?;
        let statements = match &document["Statement"] {
            Value::Array(statements) => statements.clone(),
            statement => vec![statement.clone()],
        };
        Ok(statements.iter().any(|statement| {
            statement["Effect"].as_str() == Some("Deny")
                && strings(&statement["Resource"]).contains(&resource.as_str())
                && DENIED.iter().all(|action| strings(&statement["Action"]).contains(action))
        }))
    }

    fn describe(&self) -> String {
        let target = self.resource().unwrap_or_else(|_| self.project.keys_prefix());
        format!("the IAM policy {} on {}, which denies writes to {target}", self.policy(), self.user)
    }
}

fn strings(value: &Value) -> Vec<&str> {
    match value {
        Value::String(text) => vec![text.as_str()],
        Value::Array(items) => items.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = bytes
            .get(i + 1..i + 3)
            .and_then(|hex| u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok());
        match (bytes[i], hex) {
            (b'%', Some(byte)) => {
                out.push(byte);
                i += 3;
            }
            (byte, _) => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
    };

    use super::*;

    fn stub(name: &str, script: &str) -> (Aws, PathBuf) {
        let dir = std::env::temp_dir().join(format!("innship-aws-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let program = dir.join("aws");
        fs::write(
            &program,
            format!("#!/bin/sh\ndir=\"$(dirname \"$0\")\"\necho \"$*\" >> \"$dir/argv\"\n{script}\n"),
        )
        .unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        let project = Project {
            name: "example".into(),
            bucket: Some("releases".into()),
            prefix: "app".into(),
            dir: PathBuf::new(),
        };
        let mut aws = Aws::new(
            &AwsKeys {
                user: Some("ci".into()),
                profile: Some("admin".into()),
            },
            &project,
        )
        .unwrap();
        aws.program = program.to_str().unwrap().into();
        (aws, dir)
    }

    fn argv(dir: &Path) -> Vec<String> {
        fs::read_to_string(dir.join("argv")).unwrap().lines().map(str::to_owned).collect()
    }

    const KEYS: &str = r#"case "$2" in
list-access-keys) echo '{"AccessKeyMetadata":[{"AccessKeyId":"NEWER","CreateDate":"2026-02-01T00:00:00Z"},{"AccessKeyId":"OLDER","CreateDate":"2025-01-01T00:00:00Z"}]}' ;;
create-access-key) echo '{"AccessKey":{"AccessKeyId":"FRESH","SecretAccessKey":"s3cret"}}' ;;
esac"#;

    #[test]
    fn issues_after_deleting_the_oldest_and_revokes_the_rest() {
        let (aws, dir) = stub("issue", KEYS);
        let missing = Aws::new(&AwsKeys::default(), &aws.project).err().unwrap();
        assert!(missing.to_string().contains("user in [keys.aws]"));
        let credentials = aws.issue("unused").unwrap();
        assert_eq!(credentials.access_key_id, "FRESH");
        assert_eq!(credentials.secret_access_key, "s3cret");
        assert_eq!(
            argv(&dir),
            [
                "iam list-access-keys --user-name ci --output json --profile admin",
                "iam delete-access-key --user-name ci --access-key-id OLDER --output json --profile admin",
                "iam create-access-key --user-name ci --output json --profile admin",
            ]
        );
        fs::remove_file(dir.join("argv")).unwrap();

        let keep = Credentials {
            access_key_id: "NEWER".into(),
            secret_access_key: String::new(),
        };
        assert_eq!(aws.revoke_others(&keep).unwrap(), ["OLDER"]);
        assert_eq!(
            argv(&dir)[1],
            "iam delete-access-key --user-name ci --access-key-id OLDER --output json --profile admin"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn puts_and_checks_the_policy() {
        let (aws, dir) = stub("lock", "if [ \"$2\" = get-user-policy ]; then cat \"$dir/policy\"; fi");
        aws.ensure().unwrap();
        let put = argv(&dir).remove(0);
        assert!(put.starts_with("iam put-user-policy --user-name ci --policy-name innship-protect-keys-example --policy-document "));
        assert!(put.contains("arn:aws:s3:::releases/app/keys/*"));

        let document = json!({"Version": "2012-10-17", "Statement": [aws.statement().unwrap()]}).to_string();
        let encoded: String = url::form_urlencoded::byte_serialize(document.as_bytes())
            .collect::<String>()
            .replace('+', "%20");
        for policy in [
            json!({"UserName": "ci", "PolicyName": "innship-protect-keys-example", "PolicyDocument": encoded}),
            json!({"UserName": "ci", "PolicyName": "innship-protect-keys-example", "PolicyDocument": serde_json::from_str::<Value>(&document).unwrap()}),
        ] {
            fs::write(dir.join("policy"), policy.to_string()).unwrap();
            assert!(aws.check().unwrap());
        }
        let weaker = document.replace("\"s3:DeleteObject\",", "");
        fs::write(
            dir.join("policy"),
            json!({"PolicyDocument": serde_json::from_str::<Value>(&weaker).unwrap()}).to_string(),
        )
        .unwrap();
        assert!(!aws.check().unwrap());
        fs::remove_dir_all(&dir).ok();

        let (aws, dir) = stub(
            "missing",
            "echo 'An error occurred (NoSuchEntity) when calling the GetUserPolicy operation' >&2; exit 254",
        );
        assert!(!aws.check().unwrap());
        fs::remove_dir_all(&dir).ok();
    }
}
