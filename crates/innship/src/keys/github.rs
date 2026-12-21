//! GitHub: Actions secrets set with gh, and the keys workflow run with gh workflow run.

use std::{
    collections::HashSet,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use super::{GithubKeys, SecretStore, Task, Trigger, cli};
use crate::storage::parse_time;

pub const DEFAULT_WORKFLOW: &str = "innship-keys.yml";
const CLOCK_SKEW: u64 = 30;
const FIND_RUN_FOR: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_secs(3);

pub struct Github {
    program: String,
    repo: String,
    environment: Option<String>,
    workflow: String,
    git_ref: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Run {
    database_id: u64,
    created_at: String,
}

impl Github {
    pub fn new(keys: &GithubKeys) -> Result<Self> {
        Self::with_program(keys, "gh")
    }

    fn with_program(keys: &GithubKeys, program: &str) -> Result<Self> {
        let repo = match &keys.repo {
            Some(repo) => repo.clone(),
            None => cli::run(program, &["repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner"], None)
                .context("couldn't find the GitHub repository; set repo in [keys.github] in innship.toml")?,
        };
        if repo.is_empty() {
            bail!("couldn't find the GitHub repository; set repo in [keys.github] in innship.toml");
        }
        Ok(Self {
            program: program.to_owned(),
            repo,
            environment: keys.environment.clone(),
            workflow: keys.workflow.clone().unwrap_or_else(|| DEFAULT_WORKFLOW.to_owned()),
            git_ref: keys.git_ref.clone(),
        })
    }

    fn gh(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<String> {
        cli::run(&self.program, args, stdin)
    }

    fn runs(&self) -> Result<Vec<Run>> {
        let output = self.gh(
            &[
                "run",
                "list",
                "--repo",
                &self.repo,
                "--workflow",
                &self.workflow,
                "--event",
                "workflow_dispatch",
                "--json",
                "databaseId,createdAt",
                "--limit",
                "10",
            ],
            None,
        )?;
        serde_json::from_str(&output).context("gh run list printed something other than the runs")
    }

    fn find_run(&self, before: &HashSet<u64>, since: u64) -> Result<u64> {
        let deadline = Instant::now() + FIND_RUN_FOR;
        loop {
            let run = self
                .runs()?
                .into_iter()
                .filter(|run| !before.contains(&run.database_id))
                .filter_map(|run| Some((parse_time(&run.created_at)?, run.database_id)))
                .filter(|(created, _)| *created >= since)
                .min();
            if let Some((_, id)) = run {
                return Ok(id);
            }
            if Instant::now() >= deadline {
                bail!(
                    "the {} run didn't show up in {} within two minutes; check that the workflow is on the default branch \
                     and has a workflow_dispatch trigger",
                    self.workflow,
                    self.repo
                );
            }
            std::thread::sleep(POLL);
        }
    }
}

impl SecretStore for Github {
    fn set(&self, name: &str, value: &str) -> Result<()> {
        let mut args = vec!["secret", "set", name, "--repo", &self.repo];
        if let Some(environment) = &self.environment {
            args.extend(["--env", environment]);
        }
        self.gh(&args, Some(value.as_bytes()))
            .with_context(|| format!("couldn't set {name} in {}", SecretStore::describe(self)))?;
        Ok(())
    }

    fn describe(&self) -> String {
        match &self.environment {
            Some(environment) => format!("GitHub Actions secrets of {}, environment {environment}", self.repo),
            None => format!("GitHub Actions secrets of {}", self.repo),
        }
    }
}

impl Trigger for Github {
    fn run(&self, task: Task) -> Result<()> {
        let before = self.runs().with_context(|| {
            format!(
                "couldn't list the runs of {}; check that it's on the default branch",
                Trigger::describe(self)
            )
        })?;
        let before: HashSet<u64> = before.into_iter().map(|run| run.database_id).collect();
        let since = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .saturating_sub(CLOCK_SKEW);
        let input = format!("task={}", task.as_str());
        let mut args = vec!["workflow", "run", &self.workflow, "--repo", &self.repo];
        if let Some(git_ref) = &self.git_ref {
            args.extend(["--ref", git_ref]);
        }
        args.extend(["-f", &input]);
        self.gh(&args, None).with_context(|| {
            format!(
                "couldn't start {}; check that it exists and has a workflow_dispatch trigger",
                Trigger::describe(self)
            )
        })?;
        let id = self.find_run(&before, since)?.to_string();
        eprintln!("watching run {id} of {} in {}", self.workflow, self.repo);
        cli::run_attached(&self.program, &["run", "watch", &id, "--repo", &self.repo, "--exit-status"]).with_context(|| {
            format!(
                "the {} run failed; see `gh run view {id} --repo {} --log-failed`",
                task.as_str(),
                self.repo
            )
        })
    }

    fn describe(&self) -> String {
        match &self.git_ref {
            Some(git_ref) => format!("the {} workflow in {} on {git_ref}", self.workflow, self.repo),
            None => format!("the {} workflow in {}", self.workflow, self.repo),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
    };

    use super::*;

    fn stub(name: &str, body: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("innship-github-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let script = dir.join("gh");
        fs::write(
            &script,
            format!("#!/bin/sh\nD='{}'\nprintf '%s\\n' \"$*\" >> \"$D/args\"\n{body}\n", dir.display()),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        dir
    }

    fn github(dir: &Path, keys: &GithubKeys) -> Result<Github> {
        Github::with_program(keys, dir.join("gh").to_str().unwrap())
    }

    fn args(dir: &Path) -> String {
        fs::read_to_string(dir.join("args")).unwrap_or_default()
    }

    #[test]
    fn finds_the_repo_with_gh_when_unset() {
        let dir = stub("repo", "echo owner/app");
        let github = github(&dir, &GithubKeys::default()).unwrap();
        assert_eq!(github.repo, "owner/app");
        assert_eq!(args(&dir), "repo view --json nameWithOwner -q .nameWithOwner\n");
        assert_eq!(Trigger::describe(&github), "the innship-keys.yml workflow in owner/app");
    }

    #[test]
    fn sets_secrets_on_stdin() {
        let dir = stub("set", "cat > \"$D/stdin\"");
        let keys = GithubKeys {
            repo: Some("owner/app".into()),
            environment: Some("release".into()),
            ..Default::default()
        };
        let github = github(&dir, &keys).unwrap();
        github.set("INNSHIP_SIGNING_KEY", "s3cret").unwrap();
        assert_eq!(args(&dir), "secret set INNSHIP_SIGNING_KEY --repo owner/app --env release\n");
        assert_eq!(fs::read_to_string(dir.join("stdin")).unwrap(), "s3cret");
        assert!(!args(&dir).contains("s3cret"));
        assert_eq!(
            SecretStore::describe(&github),
            "GitHub Actions secrets of owner/app, environment release"
        );
    }

    fn resign_stub(name: &str, watch_status: u8) -> PathBuf {
        stub(
            name,
            &format!(
                r#"case "$*" in
  "run list"*)
    if [ -e "$D/dispatched" ]; then
      printf '[{{"databaseId":9,"createdAt":"%s"}},{{"databaseId":7,"createdAt":"2020-01-01T00:00:00Z"}}]' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    else
      echo '[{{"databaseId":7,"createdAt":"2020-01-01T00:00:00Z"}}]'
    fi ;;
  "workflow run"*) touch "$D/dispatched" ;;
  "run watch"*) exit {watch_status} ;;
esac"#
            ),
        )
    }

    #[test]
    fn runs_the_workflow_and_watches_the_new_run() {
        let dir = resign_stub("resign", 0);
        let keys = GithubKeys {
            repo: Some("owner/app".into()),
            git_ref: Some("main".into()),
            ..Default::default()
        };
        github(&dir, &keys).unwrap().run(Task::Resign).unwrap();
        let args = args(&dir);
        let lines: Vec<&str> = args.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].starts_with("run list --repo owner/app --workflow innship-keys.yml --event workflow_dispatch"));
        assert_eq!(lines[1], "workflow run innship-keys.yml --repo owner/app --ref main -f task=resign");
        assert_eq!(lines[3], "run watch 9 --repo owner/app --exit-status");
    }

    #[test]
    fn names_the_log_command_when_the_run_fails() {
        let dir = resign_stub("resign-fails", 1);
        let keys = GithubKeys {
            repo: Some("owner/app".into()),
            ..Default::default()
        };
        let error = github(&dir, &keys).unwrap().run(Task::Resign).unwrap_err().to_string();
        assert_eq!(error, "the resign run failed; see `gh run view 9 --repo owner/app --log-failed`");
    }
}
