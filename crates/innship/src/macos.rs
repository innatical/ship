use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;

pub const CERTIFICATE: &str = "INNSHIP_APPLE_CERTIFICATE";
pub const CERTIFICATE_PASSWORD: &str = "INNSHIP_APPLE_CERTIFICATE_PASSWORD";
pub const IDENTITY: &str = "INNSHIP_APPLE_IDENTITY";
pub const KEYCHAIN: &str = "INNSHIP_APPLE_KEYCHAIN";
pub const NOTARY_PROFILE: &str = "INNSHIP_APPLE_NOTARY_PROFILE";
pub const API_KEY: &str = "INNSHIP_APPLE_API_KEY";
pub const API_KEY_ID: &str = "INNSHIP_APPLE_API_KEY_ID";
pub const API_ISSUER: &str = "INNSHIP_APPLE_API_ISSUER";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn require(name: &str) -> Result<String> {
    env(name).with_context(|| format!("set {name}"))
}

fn output(command: &mut Command) -> Result<String> {
    let program = command.get_program().to_string_lossy().into_owned();
    let output = command.output().with_context(|| format!("couldn't run {program}"))?;
    if !output.status.success() {
        bail!(
            "{program} failed: {}{}",
            String::from_utf8_lossy(&output.stderr).trim(),
            String::from_utf8_lossy(&output.stdout).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn temp_dir() -> PathBuf {
    env("RUNNER_TEMP").map(PathBuf::from).unwrap_or_else(std::env::temp_dir)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(bytes)?;
    Ok(())
}

/// Appends `name=value` to `$GITHUB_ENV` so later steps see it.
fn export(name: &str, value: &str) -> Result<()> {
    if let Some(file) = env("GITHUB_ENV") {
        let mut file = fs::OpenOptions::new().append(true).open(file)?;
        writeln!(file, "{name}={value}")?;
    }
    Ok(())
}

/// Imports the base64 .p12 in `INNSHIP_APPLE_CERTIFICATE` into a new keychain on the search list.
pub fn keychain() -> Result<()> {
    let certificate: String = require(CERTIFICATE)?.split_whitespace().collect();
    let certificate = STANDARD
        .decode(certificate)
        .with_context(|| format!("{CERTIFICATE} isn't base64"))?;
    let certificate_password = env(CERTIFICATE_PASSWORD).unwrap_or_default();
    let dir = temp_dir();
    let keychain = dir.join(format!("innship-{}.keychain-db", std::process::id()));
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    let password = innship_core::hex(&random);
    output(Command::new("security").args(["create-keychain", "-p", &password]).arg(&keychain))?;
    output(
        Command::new("security")
            .args(["set-keychain-settings", "-lut", "21600"])
            .arg(&keychain),
    )?;
    output(Command::new("security").args(["unlock-keychain", "-p", &password]).arg(&keychain))?;
    let p12 = dir.join(format!("innship-{}.p12", std::process::id()));
    write_private(&p12, &certificate)?;
    let imported = output(Command::new("security").arg("import").arg(&p12).arg("-k").arg(&keychain).args([
        "-P",
        &certificate_password,
        "-T",
        "/usr/bin/codesign",
        "-T",
        "/usr/bin/productsign",
    ]));
    let _ = fs::remove_file(&p12);
    imported?;
    output(
        Command::new("security")
            .args([
                "set-key-partition-list",
                "-S",
                "apple-tool:,apple:,codesign:",
                "-s",
                "-k",
                &password,
            ])
            .arg(&keychain),
    )?;
    let existing = output(Command::new("security").args(["list-keychains", "-d", "user"]))?;
    let mut list = Command::new("security");
    list.args(["list-keychains", "-d", "user", "-s"]).arg(&keychain);
    for line in existing.lines() {
        let path = line.trim().trim_matches('"');
        if !path.is_empty() {
            list.arg(path);
        }
    }
    output(&mut list)?;
    let identities = output(
        Command::new("security")
            .args(["find-identity", "-v", "-p", "codesigning"])
            .arg(&keychain),
    )?;
    let identity = identities
        .lines()
        .filter_map(|line| {
            line.split_once('"')
                .and_then(|(_, rest)| rest.rsplit_once('"'))
                .map(|(name, _)| name)
        })
        .find(|name| name.starts_with("Developer ID Application"))
        .or_else(|| identities.lines().find_map(|l| l.split('"').nth(1)))
        .context("the certificate has no code signing identity")?
        .to_owned();
    export(KEYCHAIN, &keychain.to_string_lossy())?;
    export(IDENTITY, &identity)?;
    println!("{identity}");
    crate::ui::done(format!("imported into {}", crate::ui::em(keychain.display())));
    Ok(())
}

/// Signs an app, DMG or executable with the Developer ID identity, hardened runtime and a secure timestamp.
pub fn sign(path: &Path, identity: Option<&str>, entitlements: Option<&Path>) -> Result<()> {
    let identity = match identity {
        Some(identity) => identity.to_owned(),
        None => require(IDENTITY).context("pass --identity or run innship macos keychain first")?,
    };
    if !path.exists() {
        bail!("{} doesn't exist", path.display());
    }
    let extension = path.extension().and_then(|e| e.to_str()).unwrap_or_default();
    if extension == "pkg" {
        bail!("installer packages are signed when they're built, with productbuild --sign");
    }
    let mut codesign = Command::new("codesign");
    codesign.args(["--force", "--timestamp", "--sign", &identity]);
    if extension != "dmg" {
        codesign.args(["--options", "runtime"]);
        if let Some(entitlements) = entitlements {
            codesign.arg("--entitlements").arg(entitlements);
        }
    }
    output(codesign.arg(path))?;
    output(Command::new("codesign").args(["--verify", "--strict", "--verbose=2"]).arg(path))?;
    crate::ui::done(format!("signed {} as {identity}", crate::ui::em(path.display())));
    Ok(())
}

#[derive(Deserialize)]
struct Submission {
    id: Option<String>,
    status: Option<String>,
    message: Option<String>,
}

/// Submits to Apple's notary service and waits, then staples the ticket and checks it.
pub fn notarize(path: &Path, staple: bool) -> Result<()> {
    if !path.exists() {
        bail!("{} doesn't exist", path.display());
    }
    let extension = path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_owned();
    if !["app", "dmg", "pkg", "zip"].contains(&extension.as_str()) {
        bail!("notarize an .app, .dmg, .pkg or .zip");
    }
    let mut cleanup = Vec::new();
    let auth = auth(&mut cleanup)?;
    let submitted = (|| {
        let upload = if extension == "app" {
            let zip = temp_dir().join(format!("innship-notarize-{}.zip", std::process::id()));
            cleanup.push(zip.clone());
            output(Command::new("ditto").args(["-c", "-k", "--keepParent"]).arg(path).arg(&zip))?;
            zip
        } else {
            path.to_owned()
        };
        let spinner = crate::ui::Progress::start(format!(
            "notarizing {}; Apple usually takes a few minutes",
            crate::ui::em(path.display())
        ));
        let result = Command::new("xcrun")
            .args(["notarytool", "submit"])
            .arg(&upload)
            .args(["--wait", "--output-format", "json"])
            .args(&auth)
            .output()
            .context("couldn't run xcrun notarytool")?;
        let stdout = String::from_utf8_lossy(&result.stdout);
        let submission: Submission = serde_json::from_str(stdout.trim()).with_context(|| {
            format!(
                "notarytool failed: {}{}",
                String::from_utf8_lossy(&result.stderr).trim(),
                stdout.trim()
            )
        })?;
        drop(spinner);
        let status = submission.status.unwrap_or_default();
        if status != "Accepted" {
            if let Some(id) = &submission.id
                && let Ok(log) = output(Command::new("xcrun").args(["notarytool", "log", id]).args(&auth))
            {
                eprintln!("{log}");
            }
            bail!("notarization finished as {status:?}: {}", submission.message.unwrap_or_default());
        }
        crate::ui::done(format!("notarized as {}", submission.id.unwrap_or_default()));
        Ok(())
    })();
    for path in cleanup {
        let _ = fs::remove_file(path);
    }
    submitted?;
    if !staple {
        return Ok(());
    }
    if extension == "zip" {
        crate::ui::note("zip archives can't be stapled, so Gatekeeper checks the app inside online");
        return Ok(());
    }
    output(Command::new("xcrun").args(["stapler", "staple"]).arg(path))?;
    output(Command::new("xcrun").args(["stapler", "validate"]).arg(path))?;
    let assess: &[&str] = match extension.as_str() {
        "dmg" => &["--type", "open", "--context", "context:primary-signature"],
        "pkg" => &["--type", "install"],
        _ => &["--type", "execute"],
    };
    output(Command::new("spctl").arg("--assess").args(assess).arg("-v").arg(path))?;
    crate::ui::done(format!("stapled {}", crate::ui::em(path.display())));
    Ok(())
}

/// notarytool's credentials: a keychain profile, or an App Store Connect API key given as its contents or a path.
fn auth(cleanup: &mut Vec<PathBuf>) -> Result<Vec<String>> {
    if let Some(profile) = env(NOTARY_PROFILE) {
        return Ok(vec!["--keychain-profile".into(), profile]);
    }
    let key = env(API_KEY).with_context(|| format!("set {NOTARY_PROFILE}, or {API_KEY}, {API_KEY_ID} and {API_ISSUER}"))?;
    let path = if key.trim_start().starts_with("-----BEGIN") {
        let path = temp_dir().join(format!("innship-notary-{}.p8", std::process::id()));
        write_private(&path, key.as_bytes())?;
        cleanup.push(path.clone());
        path
    } else {
        PathBuf::from(key)
    };
    Ok(vec![
        "--key".into(),
        path.to_string_lossy().into_owned(),
        "--key-id".into(),
        require(API_KEY_ID)?,
        "--issuer".into(),
        require(API_ISSUER)?,
    ])
}
