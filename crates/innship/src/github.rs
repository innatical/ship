use std::{path::PathBuf, process::Command};

use anyhow::{Context, Result, bail};

fn gh(args: &[&str], files: &[PathBuf]) -> Result<bool> {
    let mut command = Command::new("gh");
    command.args(args).args(files);
    if let Ok(repo) = std::env::var("GITHUB_REPOSITORY")
        && !repo.is_empty()
    {
        command.args(["--repo", &repo]);
    }
    let output = command.output().context("couldn't run gh, the GitHub CLI")?;
    if !output.status.success() && args[1] != "view" {
        bail!("gh {} failed: {}", args[1], String::from_utf8_lossy(&output.stderr).trim());
    }
    Ok(output.status.success())
}

/// Attaches `files` to the GitHub release `tag`, creating it if it doesn't exist. gh reads `GH_TOKEN` or `GITHUB_TOKEN`.
pub fn release(tag: &str, title: &str, prerelease: bool, files: &[PathBuf]) -> Result<()> {
    if gh(&["release", "view", tag, "--json", "tagName"], &[])? {
        gh(&["release", "upload", tag, "--clobber"], files)?;
    } else {
        let mut args = vec!["release", "create", tag, "--title", title, "--generate-notes"];
        if prerelease {
            args.push("--prerelease");
        }
        gh(&args, files)?;
    }
    crate::ui::done(format!(
        "attached {} files to the GitHub release {}",
        files.len(),
        crate::ui::em(tag)
    ));
    Ok(())
}
