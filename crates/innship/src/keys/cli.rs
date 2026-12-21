//! Runs the provider CLIs (gh, glab, op, aws). Secrets only ever go to them on stdin, never as
//! arguments, which other users on the machine could read.

use std::{
    io::Write,
    process::{Command, Stdio},
};

use anyhow::{Context, Result, bail};

/// Runs `program` with `args`, writes `stdin` to it, and returns what it printed, trimmed.
pub fn run(program: &str, args: &[&str], stdin: Option<&[u8]>) -> Result<String> {
    run_with(Command::new(program).args(args), program, stdin)
}

/// Runs a prepared command the same way as [`run`]. `name` is what errors call it.
pub fn run_with(command: &mut Command, name: &str, stdin: Option<&[u8]>) -> Result<String> {
    let mut child = command
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("couldn't run {name}; is it installed and on PATH?"))?;
    if let Some(input) = stdin {
        let mut pipe = child.stdin.take().expect("stdin is piped");
        pipe.write_all(input).with_context(|| format!("couldn't write to {name}"))?;
    }
    let output = child.wait_with_output().with_context(|| format!("{name} didn't finish"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
        bail!("{name} failed: {detail}");
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Runs `program` with the terminal attached, for commands that show progress or ask questions themselves.
pub fn run_attached(program: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(program)
        .args(args)
        .status()
        .with_context(|| format!("couldn't run {program}; is it installed and on PATH?"))?;
    if !status.success() {
        bail!("{program} {} failed", args.first().copied().unwrap_or_default());
    }
    Ok(())
}

/// A shell command from innship.toml, with `{name}`-style placeholders already filled in.
pub fn shell(script: &str) -> Command {
    if cfg!(windows) {
        let mut command = Command::new("cmd");
        command.arg("/C").arg(script);
        command
    } else {
        let mut command = Command::new("sh");
        command.arg("-c").arg(script);
        command
    }
}

/// Writes an executable test stub from a child process, since an open write handle in this one can leak into
/// another test thread's fork and make running the stub fail with ETXTBSY on Linux.
#[cfg(all(test, unix))]
pub fn write_stub(path: &std::path::Path, script: &str) {
    let path = path.to_str().expect("a UTF-8 path");
    let mut command = Command::new("sh");
    command.args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh", path]);
    run_with(&mut command, "sh", Some(script.as_bytes())).unwrap();
}
