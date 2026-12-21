//! GitLab: CI/CD variables set with glab, and the resign pipeline run through the GitLab API with glab.

use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use super::{GitlabKeys, SecretStore, Task, Trigger, cli};

const ALL_ENVIRONMENTS: &str = "*";
const GIVE_UP_AFTER: Duration = Duration::from_secs(60 * 60);

pub struct Gitlab {
    program: String,
    project: String,
    environment: Option<String>,
    git_ref: Option<String>,
    interval: Duration,
}

impl Gitlab {
    pub fn new(keys: &GitlabKeys) -> Result<Self> {
        let Some(project) = keys.project.clone().filter(|project| !project.is_empty()) else {
            bail!("set project in [keys.gitlab] in innship.toml to the GitLab project, such as group/project");
        };
        Ok(Self {
            program: "glab".into(),
            project,
            environment: keys.environment.clone(),
            git_ref: keys.git_ref.clone(),
            interval: Duration::from_secs(5),
        })
    }

    /// Calls `glab api` on `path` under this project, sending `body` as JSON on stdin.
    fn api(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let endpoint = format!("projects/{}{path}", encode(&self.project));
        let mut args = vec!["api", &endpoint, "--method", method];
        let body = body.map(Value::to_string);
        if body.is_some() {
            args.extend(["--header", "Content-Type: application/json", "--input", "-"]);
        }
        let output = cli::run(&self.program, &args, body.as_deref().map(str::as_bytes))?;
        if output.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&output).with_context(|| format!("glab api {endpoint} didn't answer with JSON"))
    }

    fn scope(&self) -> &str {
        self.environment.as_deref().unwrap_or(ALL_ENVIRONMENTS)
    }

    fn default_branch(&self) -> Result<String> {
        let project = self
            .api("GET", "", None)
            .with_context(|| format!("couldn't read the GitLab project {}", self.project))?;
        match project["default_branch"].as_str() {
            Some(branch) => Ok(branch.to_owned()),
            None => bail!("{} has no default branch; set ref in [keys.gitlab] in innship.toml", self.project),
        }
    }
}

impl SecretStore for Gitlab {
    fn set(&self, name: &str, value: &str) -> Result<()> {
        let mut body = json!({
            "value": value,
            "masked": true,
            "raw": true,
            "variable_type": "env_var",
            "environment_scope": self.scope(),
        });
        let path = format!("/variables/{}?filter%5Benvironment_scope%5D={}", encode(name), encode(self.scope()));
        let result = match self.api("PUT", &path, Some(&body)) {
            Err(error) if format!("{error:#}").contains("404") => {
                body["key"] = name.into();
                body["protected"] = false.into();
                self.api("POST", "/variables", Some(&body))
            }
            result => result,
        };
        result.with_context(|| format!("couldn't set {name} in {}", SecretStore::describe(self)))?;
        Ok(())
    }

    fn describe(&self) -> String {
        match &self.environment {
            Some(environment) => format!("GitLab CI/CD variables of {}, environment scope {environment}", self.project),
            None => format!("GitLab CI/CD variables of {}", self.project),
        }
    }
}

impl Trigger for Gitlab {
    fn run(&self, task: Task) -> Result<()> {
        let task = task.as_str();
        let git_ref = match &self.git_ref {
            Some(git_ref) => git_ref.clone(),
            None => self.default_branch()?,
        };
        let body = json!({"ref": git_ref, "variables": [{"key": "INNSHIP_TASK", "value": task}]});
        let pipeline = self
            .api("POST", "/pipeline", Some(&body))
            .with_context(|| format!("couldn't start a pipeline on {git_ref} in {}", self.project))?;
        let Some(id) = pipeline["id"].as_u64() else {
            bail!("GitLab didn't say which pipeline it started in {}", self.project);
        };
        let web_url = pipeline["web_url"].as_str().unwrap_or_default().to_owned();
        eprintln!("started the {task} pipeline {web_url}");
        let deadline = Instant::now() + GIVE_UP_AFTER;
        let mut last = String::new();
        loop {
            let pipeline = self.api("GET", &format!("/pipelines/{id}"), None)?;
            let status = pipeline["status"].as_str().unwrap_or_default();
            if status != last {
                eprintln!("pipeline {id}: {status}");
                last = status.to_owned();
            }
            match status {
                "success" => return Ok(()),
                "failed" | "canceled" | "skipped" => bail!("the {task} pipeline {status}; see {web_url}"),
                _ if Instant::now() >= deadline => bail!("the {task} pipeline didn't finish within an hour; see {web_url}"),
                _ => std::thread::sleep(self.interval),
            }
        }
    }

    fn describe(&self) -> String {
        format!("a pipeline in {} with INNSHIP_TASK set", self.project)
    }
}

fn encode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (byte as char).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_project_paths() {
        assert_eq!(encode("group/sub group/app"), "group%2Fsub%20group%2Fapp");
        assert_eq!(encode("*"), "%2A");
    }

    #[test]
    fn needs_a_project() {
        let error = Gitlab::new(&GitlabKeys::default()).err().unwrap().to_string();
        assert!(error.contains("project in [keys.gitlab]"));
    }

    #[cfg(unix)]
    mod stubbed {
        use std::{
            fs,
            os::unix::fs::PermissionsExt,
            path::{Path, PathBuf},
        };

        use super::*;

        fn stub(name: &str, body: &str) -> (PathBuf, Gitlab) {
            let dir = std::env::temp_dir().join(format!("innship-gitlab-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let script = dir.join("glab");
            fs::write(
                &script,
                format!("#!/bin/sh\nD='{}'\nprintf '%s\\n' \"$*\" >> \"$D/args\"\n{body}\n", dir.display()),
            )
            .unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
            let keys = GitlabKeys {
                project: Some("group/app".into()),
                ..Default::default()
            };
            let mut gitlab = Gitlab::new(&keys).unwrap();
            gitlab.program = script.to_str().unwrap().to_owned();
            gitlab.interval = Duration::ZERO;
            (dir, gitlab)
        }

        fn read(dir: &Path, file: &str) -> String {
            fs::read_to_string(dir.join(file)).unwrap_or_default()
        }

        #[test]
        fn updates_an_existing_variable() {
            let (dir, gitlab) = stub("update", "cat >> \"$D/stdin\"; echo '{}'");
            gitlab.set("INNSHIP_SIGNING_KEY", "s3cret").unwrap();
            assert_eq!(
                read(&dir, "args"),
                "api projects/group%2Fapp/variables/INNSHIP_SIGNING_KEY?filter%5Benvironment_scope%5D=%2A --method PUT \
                 --header Content-Type: application/json --input -\n"
            );
            let body: Value = serde_json::from_str(&read(&dir, "stdin")).unwrap();
            assert_eq!(body["value"], "s3cret");
            assert_eq!(body["masked"], true);
            assert_eq!(body["environment_scope"], "*");
            assert!(body.get("protected").is_none());
        }

        #[test]
        fn creates_a_missing_variable() {
            let body = r#"case "$*" in
  *"--method PUT"*) cat > /dev/null; echo '{"message":"404 Variable Not Found"}'; echo 'HTTP 404' >&2; exit 1 ;;
  *) cat > "$D/stdin"; echo '{}' ;;
esac"#;
            let (dir, mut gitlab) = stub("create", body);
            gitlab.environment = Some("production".into());
            gitlab.set("AWS_SECRET_ACCESS_KEY", "abc/def+ghi").unwrap();
            let args = read(&dir, "args");
            assert!(
                args.lines()
                    .nth(1)
                    .unwrap()
                    .starts_with("api projects/group%2Fapp/variables --method POST")
            );
            assert!(!args.contains("abc/def"));
            let body: Value = serde_json::from_str(&read(&dir, "stdin")).unwrap();
            assert_eq!(body["key"], "AWS_SECRET_ACCESS_KEY");
            assert_eq!(body["value"], "abc/def+ghi");
            assert_eq!(body["protected"], false);
            assert_eq!(body["environment_scope"], "production");
        }

        #[test]
        fn other_failures_dont_create() {
            let (dir, gitlab) = stub("forbidden", "echo 'HTTP 403' >&2; exit 1");
            let error = format!("{:#}", gitlab.set("INNSHIP_SIGNING_KEY", "s3cret").unwrap_err());
            assert!(error.contains("couldn't set INNSHIP_SIGNING_KEY"));
            assert_eq!(read(&dir, "args").lines().count(), 1);
        }

        fn pipeline_stub(name: &str, last: &str) -> (PathBuf, Gitlab) {
            stub(
                name,
                &format!(
                    r#"case "$*" in
  "api projects/group%2Fapp --method GET") echo '{{"default_branch":"trunk"}}' ;;
  *"/pipeline --method POST"*) cat > "$D/stdin"; echo '{{"id":42,"web_url":"https://gitlab.example/p/42"}}' ;;
  *"/pipelines/42"*)
    if [ -e "$D/polled" ]; then echo '{{"status":"{last}"}}'; else touch "$D/polled"; echo '{{"status":"running"}}'; fi ;;
esac"#
                ),
            )
        }

        #[test]
        fn runs_the_pipeline_on_the_default_branch() {
            let (dir, gitlab) = pipeline_stub("pipeline", "success");
            gitlab.run(Task::Resign).unwrap();
            let body: Value = serde_json::from_str(&read(&dir, "stdin")).unwrap();
            assert_eq!(
                body,
                json!({"ref": "trunk", "variables": [{"key": "INNSHIP_TASK", "value": "resign"}]})
            );
            assert_eq!(read(&dir, "args").lines().filter(|line| line.contains("/pipelines/42")).count(), 2);
        }

        #[test]
        fn fails_with_the_pipeline_url() {
            let (_dir, mut gitlab) = pipeline_stub("pipeline-fails", "failed");
            gitlab.git_ref = Some("main".into());
            let error = gitlab.run(Task::Resign).unwrap_err().to_string();
            assert_eq!(error, "the resign pipeline failed; see https://gitlab.example/p/42");
        }
    }
}
