use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::Command,
};

use innship_update::{KeyRequest, Updater, content_key, decode_key};

const SEED: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const CONTEXT: &str = "example-app/v1\n";
const CONTENT_SECRET: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";

struct Project {
    dir: PathBuf,
    public: String,
}

impl Project {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("innship-e2e-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("dist")).unwrap();
        let public = innship_core::SecretKey::parse(SEED).unwrap().public().encode();
        fs::write(dir.join("example.pub"), format!("{public}\n")).unwrap();
        let store = dir.join("store");
        fs::write(
            dir.join("innship.toml"),
            format!(
                "name = \"example-app\"\ncontext = \"example-app/v1\\n\"\npublic_key = \"example.pub\"\nstorage = \"file://{}\"\n",
                store.to_string_lossy().replace('\\', "/")
            ),
        )
        .unwrap();
        Self { dir, public }
    }

    fn innship(&self, args: &[&str]) -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_innship"))
            .env_remove("GITHUB_ACTIONS")
            .args(args)
            .current_dir(&self.dir)
            .env("INNSHIP_SIGNING_KEY", SEED)
            .env("INNSHIP_CONTENT_SECRET", CONTENT_SECRET)
            .env_remove("INNSHIP_STORAGE")
            .env_remove("INNSHIP_CONFIG")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "innship {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr)
    }

    fn publish(&self, version: &str, file: &str, contents: &[u8]) {
        let path = self.dir.join("dist").join(file);
        fs::write(&path, contents).unwrap();
        self.innship(&["publish", "--version", version, path.to_str().unwrap()]);
    }

    fn serve(&self) -> String {
        let root = self.dir.join("store");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                loop {
                    let mut header = String::new();
                    if reader.read_line(&mut header).unwrap() == 0 || header.trim().is_empty() {
                        break;
                    }
                }
                let path = line.split_whitespace().nth(1).unwrap_or("/").trim_start_matches('/');
                let mut stream = &stream;
                match fs::read(root.join(path)) {
                    Ok(body) => {
                        write!(
                            stream,
                            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                            body.len()
                        )
                        .unwrap();
                        stream.write_all(&body).unwrap();
                    }
                    Err(_) => write!(stream, "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").unwrap(),
                }
            }
        });
        format!("http://{address}")
    }

    fn updater(&self, base: &str, current: &str, asset: &str, installed: &Path) -> Updater {
        Updater::new("example-app", base, &self.public, CONTEXT)
            .unwrap()
            .current(Some(current))
            .asset(asset)
            .install_path(installed)
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn publishes_and_updates_a_single_file_app() {
    let project = Project::new("file");
    let asset = "example-app-linux-x86_64.AppImage";
    project.publish("v1.0.0", asset, b"one");
    project.publish("v1.1.0", asset, b"one point one");
    project.innship(&["sign", "dist/example-app-linux-x86_64.AppImage"]);
    project.innship(&["verify", "dist/example-app-linux-x86_64.AppImage"]);
    let base = project.serve();

    let installed = project.dir.join("example-app.AppImage");
    fs::write(&installed, b"one").unwrap();
    let updater = project.updater(&base, "1.0.0", asset, &installed);
    let update = updater.check().unwrap().expect("1.1.0 is offered");
    assert_eq!(update.version, "1.1.0");
    let staged = updater.prepare(&update).unwrap();
    assert_eq!(fs::read(staged.path()).unwrap(), b"one point one");
    staged.swap().unwrap();
    assert_eq!(fs::read(&installed).unwrap(), b"one point one");
    updater.tidy();
    assert!(!project.dir.join(".example-app.AppImage.new").exists());

    assert!(project.updater(&base, "1.1.0", asset, &installed).check().unwrap().is_none());
    assert!(
        project
            .updater(&base, "1.0.0", "missing.exe", &installed)
            .check()
            .unwrap()
            .is_none()
    );
    assert!(
        Updater::new("example-app", &base, &project.public, "other/v1\n")
            .unwrap()
            .current(Some("1.0.0"))
            .asset(asset)
            .install_path(&installed)
            .check()
            .is_err()
    );
    assert!(project.updater(&base, "1.0.0", asset, &installed).channel("beta").check().is_err());

    project.innship(&["revoke", "1.1.0"]);
    let update = project
        .updater(&base, "1.1.0", asset, &installed)
        .check()
        .unwrap()
        .expect("revoked clients move back");
    assert_eq!(update.version, "1.0.0");
    assert!(project.updater(&base, "1.0.0", asset, &installed).check().unwrap().is_none());

    project.publish("1.2.0-beta.1", asset, b"beta");
    project.innship(&["promote", "1.0.0", "--to", "canary"]);
    let status = project.innship(&["status"]);
    assert!(status.contains("beta         1.2.0-beta.1"), "{status}");
    assert!(status.contains("1.1.0                    revoked"), "{status}");
    let beta = project.updater(&base, "1.0.0", asset, &installed).channel("beta");
    assert_eq!(beta.check().unwrap().unwrap().version, "1.2.0-beta.1");
}

#[test]
fn rejects_a_tampered_download() {
    let project = Project::new("tamper");
    let asset = "example-app-windows-x86_64.exe";
    project.publish("2.0.0", asset, b"real");
    fs::write(project.dir.join("store/2.0.0").join(asset), b"evil").unwrap();
    let base = project.serve();
    let installed = project.dir.join("example-app.exe");
    fs::write(&installed, b"old").unwrap();
    let updater = project.updater(&base, "1.0.0", asset, &installed);
    let update = updater.check().unwrap().unwrap();
    assert!(updater.prepare(&update).is_err());
    assert_eq!(fs::read(&installed).unwrap(), b"old");
}

#[cfg(target_os = "macos")]
#[test]
fn stages_mac_apps_from_dmg_and_zip() {
    let project = Project::new("mac");
    let app = project.dir.join("build/Example.app/Contents/MacOS");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("example-app"), b"two").unwrap();
    let dmg = project.dir.join("dist/example-app-macos.dmg");
    let zip = project.dir.join("dist/example-app-macos.zip");
    let made = Command::new("hdiutil")
        .args(["create", "-quiet", "-fs", "HFS+", "-format", "UDZO", "-srcfolder"])
        .arg(project.dir.join("build"))
        .arg(&dmg)
        .status()
        .unwrap();
    assert!(made.success());
    let zipped = Command::new("ditto")
        .args(["-c", "-k", "--keepParent"])
        .arg(project.dir.join("build/Example.app"))
        .arg(&zip)
        .status()
        .unwrap();
    assert!(zipped.success());
    project.innship(&["publish", "--version", "2.0.0", dmg.to_str().unwrap(), zip.to_str().unwrap()]);
    let base = project.serve();

    for asset in ["example-app-macos.dmg", "example-app-macos.zip"] {
        let installed = project.dir.join("Example.app");
        let _ = fs::remove_dir_all(&installed);
        fs::create_dir_all(installed.join("Contents/MacOS")).unwrap();
        fs::write(installed.join("Contents/MacOS/example-app"), b"one").unwrap();
        let updater = project.updater(&base, "1.0.0", asset, &installed);
        let staged = updater.prepare(&updater.check().unwrap().unwrap()).unwrap();
        staged.swap().unwrap();
        assert_eq!(fs::read(installed.join("Contents/MacOS/example-app")).unwrap(), b"two", "{asset}");
    }
}

fn derived_keys(request: &KeyRequest) -> Result<[u8; 32], Box<dyn std::error::Error + Send + Sync>> {
    assert_eq!(
        (request.name, request.channel, request.version),
        ("example-app", "testers-q7x2", "2.0.0-rc.1")
    );
    Ok(content_key(&decode_key(CONTENT_SECRET).unwrap(), request.name, request.build))
}

#[test]
fn publishes_and_updates_a_private_build() {
    let project = Project::new("private");
    let asset = "example-app-linux-x86_64.AppImage";
    project.publish("1.0.0", asset, b"public one");
    let contents: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
    let path = project.dir.join("dist").join(asset);
    fs::write(&path, &contents).unwrap();
    let out = project.innship(&[
        "publish",
        "--version",
        "2.0.0-rc.1",
        "--channel",
        "testers-q7x2",
        "--private",
        path.to_str().unwrap(),
    ]);
    let build = out
        .split("private build ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    assert_eq!(
        project.innship(&["content-key", "2.0.0-rc.1"]).trim(),
        project.innship(&["content-key", &build]).trim()
    );

    let mut keys = Vec::new();
    let mut dirs = vec![project.dir.join("store")];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir).unwrap().flatten() {
            if entry.path().is_dir() {
                dirs.push(entry.path());
            } else {
                keys.push(
                    entry
                        .path()
                        .strip_prefix(project.dir.join("store"))
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
            }
        }
    }
    let private: Vec<_> = keys.iter().filter(|k| k.starts_with("private/")).collect();
    assert_eq!(private.len(), 3, "{keys:?}");
    for key in private {
        assert!(
            !key.contains("2.0.0") && !key.contains("rc.1") && !key.contains("AppImage"),
            "{key}"
        );
    }
    let sealed_key = keys.iter().find(|k| k.starts_with("private/") && !k.contains("manifest")).unwrap();
    let sealed_path = project.dir.join("store").join(sealed_key);
    let sealed = fs::read(&sealed_path).unwrap();
    assert!(!sealed.windows(64).any(|w| w == &contents[..64]));

    let base = project.serve();
    let installed = project.dir.join("example-app.AppImage");
    fs::write(&installed, b"public one").unwrap();
    let testers = |provider: bool| {
        let updater = project.updater(&base, "1.0.0", asset, &installed).channel("testers-q7x2");
        if provider { updater.key_provider(derived_keys) } else { updater }
    };

    let update = testers(false).check().unwrap().expect("check needs no key");
    assert_eq!(update.build(), Some(build.as_str()));
    assert!(testers(false).prepare(&update).is_err());

    let updater = testers(true);
    let staged = updater.prepare(&update).unwrap();
    assert_eq!(fs::read(staged.path()).unwrap(), contents);

    let wrong = project
        .updater(&base, "1.0.0", asset, &installed)
        .channel("testers-q7x2")
        .key_provider(|_| Ok([9; 32]));
    let error = wrong.prepare(&update).unwrap_err().to_string();
    assert!(error.contains("didn't decrypt"), "{error}");
    assert!(!project.dir.join(".example-app.AppImage.new").exists());

    let mut tampered = sealed.clone();
    tampered[70_000] ^= 1;
    fs::write(&sealed_path, &tampered).unwrap();
    assert!(updater.prepare(&update).is_err());
    fs::write(&sealed_path, &sealed[..sealed.len() - 100]).unwrap();
    assert!(updater.prepare(&update).is_err());
    fs::write(&sealed_path, &sealed[..2 * (65_536 + 16)]).unwrap();
    assert!(updater.prepare(&update).is_err());
    fs::write(&sealed_path, &sealed).unwrap();
    assert_eq!(fs::read(updater.prepare(&update).unwrap().path()).unwrap(), contents);

    assert!(project.updater(&base, "1.0.0", asset, &installed).check().unwrap().is_none());
    let status = project.innship(&["status"]);
    assert!(status.contains(&format!("testers-q7x2 2.0.0-rc.1 (private {build})")), "{status}");
}

#[test]
fn makes_content_secrets() {
    let project = Project::new("content-secret");
    project.innship(&["keygen", "--content", "--out", "content.key"]);
    let text = fs::read_to_string(project.dir.join("content.key")).unwrap();
    assert!(decode_key(&text).is_some());
}

#[test]
fn picks_the_newest_release_a_client_runs_on() {
    let project = Project::new("requires");
    let asset = "example-app-linux-x86_64.AppImage";
    let path = project.dir.join("dist").join(asset);
    let publish = |version: &str, contents: &[u8], extra: &[&str]| {
        fs::write(&path, contents).unwrap();
        let mut args = vec!["publish", "--version", version];
        args.extend_from_slice(extra);
        args.push(path.to_str().unwrap());
        project.innship(&args);
    };
    publish("1.0.0", b"one", &["--requires", "os=1.0.0"]);
    publish("1.1.0", b"one point one", &["--requires", "os=1.0.0", "--meta", "protocol=2"]);
    publish("1.2.0", b"needs a newer os", &["--requires", "os=2.0.0", "--meta", "protocol=2"]);
    let base = project.serve();
    let installed = project.dir.join("example-app.AppImage");
    fs::write(&installed, b"one").unwrap();

    let on = |os: &str| project.updater(&base, "1.0.0", asset, &installed).provides("os", os).unwrap();
    assert_eq!(on("2.0.0").check().unwrap().unwrap().version, "1.2.0");
    let update = on("1.5.0").check().unwrap().unwrap();
    assert_eq!(update.version, "1.1.0");
    assert_eq!(update.manifest.meta["protocol"], 2);
    assert!(project.updater(&base, "1.0.0", asset, &installed).check().unwrap().is_none());
    let old_protocol = on("2.0.0").accept(|release| !release.meta.contains_key("protocol"));
    assert!(old_protocol.check().unwrap().is_none());

    let listed = on("1.0.0").releases().unwrap();
    assert_eq!(listed.releases.len(), 3);
    assert_eq!(listed.releases[0].channels, ["stable"]);

    project.innship(&["publish", "--version", "1.2.1", "--from", "1.2.0", "--requires", "os=1.5.0"]);
    assert_eq!(on("1.5.0").check().unwrap().unwrap().version, "1.2.1");
    project.innship(&["revoke", "--below", "1.2.1"]);
    let fresh = on("1.5.0");
    let downloaded = project.dir.join("downloaded");
    let release = fresh.newest().unwrap().unwrap();
    fresh.download(&fresh.update(&release, asset).unwrap(), &downloaded).unwrap();
    assert_eq!(fs::read(&downloaded).unwrap(), b"needs a newer os");
    assert!(project.innship(&["status"]).contains("everything below 1.2.1 is revoked"));
}

#[test]
fn refuses_replayed_pointers_and_follows_key_rotations() {
    let project = Project::new("rotate");
    let asset = "example-app-linux-x86_64.AppImage";
    project.publish("1.0.0", asset, b"one");
    let old_pointer = fs::read(project.dir.join("store/channels/stable.json")).unwrap();
    let old_signature = fs::read(project.dir.join("store/channels/stable.json.sig")).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    project.publish("1.1.0", asset, b"two");
    let base = project.serve();
    let installed = project.dir.join("example-app.AppImage");
    fs::write(&installed, b"one").unwrap();
    let state = project.dir.join("state");
    let updater = || project.updater(&base, "1.0.0", asset, &installed).state_dir(&state);
    assert_eq!(updater().check().unwrap().unwrap().version, "1.1.0");

    let current_pointer = fs::read(project.dir.join("store/channels/stable.json")).unwrap();
    let current_signature = fs::read(project.dir.join("store/channels/stable.json.sig")).unwrap();
    fs::write(project.dir.join("store/channels/stable.json"), &old_pointer).unwrap();
    fs::write(project.dir.join("store/channels/stable.json.sig"), &old_signature).unwrap();
    let error = updater().check().unwrap_err().to_string();
    assert!(error.contains("replay"), "{error}");
    fs::write(project.dir.join("store/channels/stable.json"), &current_pointer).unwrap();
    fs::write(project.dir.join("store/channels/stable.json.sig"), &current_signature).unwrap();

    let backup = innship_core::SecretKey::from_seed([5; 32]);
    let new = innship_core::SecretKey::from_seed([6; 32]);
    let config = fs::read_to_string(project.dir.join("innship.toml")).unwrap();
    fs::write(project.dir.join("backup.pub"), backup.public().encode()).unwrap();
    fs::write(project.dir.join("new.pub"), new.public().encode()).unwrap();
    fs::write(project.dir.join("innship.toml"), format!("backup_key = \"backup.pub\"\n{config}")).unwrap();
    let rotating = || updater().backup_key(&backup.public().encode()).unwrap();
    let stateless = || {
        project
            .updater(&base, "1.0.0", asset, &installed)
            .backup_key(&backup.public().encode())
            .unwrap()
    };
    assert_eq!(rotating().check().unwrap().unwrap().version, "1.1.0");

    std::thread::sleep(std::time::Duration::from_millis(1100));
    let breach = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    project.publish("1.2.0", asset, b"leaked key");
    let leaked_pointer = fs::read(project.dir.join("store/channels/stable.json")).unwrap();
    let leaked_signature = fs::read(project.dir.join("store/channels/stable.json.sig")).unwrap();
    fs::create_dir_all(project.dir.join("store/keys")).unwrap();
    fs::write(project.dir.join("store/keys/1.json"), b"{}").unwrap();

    let cli = |args: &[&str], signing: &str| {
        Command::new(env!("CARGO_BIN_EXE_innship"))
            .env_remove("GITHUB_ACTIONS")
            .args(args)
            .current_dir(&project.dir)
            .env("INNSHIP_SIGNING_KEY", signing)
            .env("INNSHIP_BACKUP_KEY", backup.encode())
            .env_remove("INNSHIP_STORAGE")
            .env_remove("INNSHIP_CONFIG")
            .output()
            .unwrap()
    };
    let since = breach.to_string();
    let rotate = [
        "rotate",
        "--to",
        "new.pub",
        "--revoke-since",
        since.as_str(),
        "--backup-only",
        "--yes",
    ];
    let output = cli(&rotate, SEED);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("keys/1.json isn't signed with the backup key"), "{stderr}");
    assert!(stderr.contains("1.2.0, which was uploaded after the cutoff"), "{stderr}");
    assert!(project.dir.join("store/keys/2.json").exists());
    assert!(!cli(&["resign"], SEED).status.success());

    let error = stateless().check().unwrap_err().to_string();
    assert!(error.contains("retired by key rotation 2"), "{error}");

    let output = cli(&["resign"], &new.encode());
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("revoked 1.2.0"), "{stderr}");
    assert!(stderr.contains("stable is on 1.1.0"), "{stderr}");
    assert!(!cli(&["resign"], &new.encode()).status.success());

    assert!(updater().check().is_err());
    assert!(stateless().check().is_err());
    let waited = || stateless().rotation_wait(std::time::Duration::ZERO);
    assert_eq!(waited().check().unwrap().unwrap().version, "1.1.0");
    let waiting = || rotating().rotation_wait(std::time::Duration::from_secs(2));
    let error = waiting().check().unwrap_err().to_string();
    assert!(error.contains("retired by key rotation 2"), "{error}");
    assert!(!waiting().trusted(b"x", &new.sign(CONTEXT.as_bytes(), b"x")));
    std::thread::sleep(std::time::Duration::from_millis(2100));
    assert_eq!(waiting().check().unwrap().unwrap().version, "1.1.0");
    assert_eq!(rotating().check().unwrap().unwrap().version, "1.1.0");
    assert!(rotating().trusted(b"x", &new.sign(CONTEXT.as_bytes(), b"x")));
    let pinned = Updater::new("example-app", &base, &new.public().encode(), CONTEXT)
        .unwrap()
        .key_epoch(2)
        .current(Some("1.0.0"))
        .asset(asset)
        .install_path(&installed);
    assert_eq!(pinned.check().unwrap().unwrap().version, "1.1.0");

    fs::write(project.dir.join("store/channels/stable.json"), &leaked_pointer).unwrap();
    fs::write(project.dir.join("store/channels/stable.json.sig"), &leaked_signature).unwrap();
    assert!(waited().check().is_err());
    assert!(rotating().check().is_err());
}

#[cfg(unix)]
#[test]
fn sets_up_keys_recovers_from_a_breach_and_rotates_the_backup() {
    let dir = std::env::temp_dir().join(format!("innship-e2e-keys-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("dist")).unwrap();
    let project = Project {
        dir: dir.clone(),
        public: String::new(),
    };
    fs::write(
        dir.join("innship.toml"),
        r#"[keys]
wait = "1h"
secrets = "command"
trigger = "command"
storage_credentials = "none"
lock = "none"
backup = "file"

[keys.command]
set_secret = "mkdir -p secrets && cat > secrets/{name}"
trigger = 'INNSHIP_SIGNING_KEY="$(cat secrets/INNSHIP_SIGNING_KEY)" "$INNSHIP_BIN" "$INNSHIP_TASK"'

[keys.file]
path = "backup.key"
"#,
    )
    .unwrap();
    let signing_key = || fs::read_to_string(dir.join("secrets/INNSHIP_SIGNING_KEY")).unwrap();
    let innship = |args: &[&str], signing: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_innship"));
        command.env_remove("GITHUB_ACTIONS");
        command
            .args(args)
            .current_dir(&dir)
            .env("INNSHIP_BIN", env!("CARGO_BIN_EXE_innship"))
            .env("INNSHIP_BACKUP_PASSPHRASE", "correct horse battery staple")
            .env_remove("INNSHIP_STORAGE")
            .env_remove("INNSHIP_CONFIG")
            .env_remove("INNSHIP_SIGNING_KEY");
        if let Some(signing) = signing {
            command.env("INNSHIP_SIGNING_KEY", signing);
        }
        let output = command.output().unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let ok = |args: &[&str], signing: Option<&str>| {
        let (success, stdout, stderr) = innship(args, signing);
        assert!(success, "innship {args:?}\n{stdout}\n{stderr}");
        stdout + &stderr
    };
    let asset = "example-app-linux-x86_64.AppImage";
    let publish = |version: &str, contents: &[u8]| {
        let path = dir.join("dist").join(asset);
        fs::write(&path, contents).unwrap();
        ok(&["publish", "--version", version, path.to_str().unwrap()], Some(&signing_key()));
    };

    let storage = format!("file://{}", dir.join("store").to_string_lossy());
    ok(&["init", "--name", "example-app", "--storage", &storage, "--yes"], None);
    let config = fs::read_to_string(dir.join("innship.toml")).unwrap();
    assert!(
        config.contains("public_key = ") && config.contains("backup_key = ") && config.contains("epoch = 0"),
        "{config}"
    );
    assert!(dir.join("backup.key").exists());
    let (again, _, stderr) = innship(&["init", "--yes"], None);
    assert!(!again && stderr.contains("already has a signing key"), "{stderr}");
    let first = innship_core::SecretKey::parse(&signing_key()).unwrap().public().encode();
    let toml: toml::Table = config.parse().unwrap();
    let backup = toml["backup_key"].as_str().unwrap().to_owned();
    assert_eq!(toml["public_key"].as_str(), Some(first.as_str()));

    publish("1.0.0", b"one");
    assert!(ok(&["watch"], None).contains("✓ key epoch 0"));
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let breach = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    publish("1.1.0", b"leaked key");

    let output = ok(&["breach", "--since", &breach, "--yes"], None);
    assert!(output.contains("wrote keys/1.json"), "{output}");
    assert!(output.contains("1.1.0, which was uploaded after the cutoff"), "{output}");
    assert!(output.contains("revoked 1.1.0"), "{output}");
    assert!(output.contains("CI re-signed the releases"), "{output}");
    let second = innship_core::SecretKey::parse(&signing_key()).unwrap().public().encode();
    assert_ne!(first, second);
    assert!(fs::read_to_string(dir.join("innship.toml")).unwrap().contains("epoch = 1"));
    let watched = ok(&["watch"], None);
    assert!(
        watched.contains("✓ key epoch 1") && watched.contains("rotation 1 takes effect"),
        "{watched}"
    );
    let env = ok(&["key", "--env"], None);
    assert!(
        env.contains(&format!("INNSHIP_PUBLIC_KEY={first}")) && env.contains("INNSHIP_KEY_EPOCH=0"),
        "{env}"
    );
    let (rotated, _, stderr) = innship(&["backup", "rotate", "--yes"], None);
    assert!(!rotated && stderr.contains("waiting to take effect"), "{stderr}");
    let two_hours_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
    let file = fs::File::options().write(true).open(dir.join("store/keys/1.json")).unwrap();
    file.set_modified(two_hours_ago).unwrap();
    let env = ok(&["key", "--env"], None);
    assert!(
        env.contains(&format!("INNSHIP_PUBLIC_KEY={second}")) && env.contains("INNSHIP_KEY_EPOCH=1"),
        "{env}"
    );
    assert!(env.contains("INNSHIP_ROTATION_WAIT=3600"), "{env}");

    let base = project.serve();
    let installed = dir.join("example-app.AppImage");
    fs::write(&installed, b"old").unwrap();
    let updater = || {
        Updater::new("example-app", &base, &first, "example-app/v1\n")
            .unwrap()
            .backup_key(&backup)
            .unwrap()
            .rotation_wait(std::time::Duration::ZERO)
            .current(Some("0.9.0"))
            .asset(asset)
            .install_path(&installed)
    };
    assert_eq!(updater().check().unwrap().unwrap().version, "1.0.0");

    let output = ok(&["backup", "rotate", "--yes"], None);
    assert!(
        output.contains("CI co-signed rotation 2") && output.contains("wrote keys/2.json"),
        "{output}"
    );
    assert!(!dir.join("store/drafts/keys/2.json").exists());
    ok(&["backup", "check"], None);
    assert!(ok(&["watch"], None).contains("✓ key epoch 2"));
    let env = ok(&["key", "--env"], None);
    assert!(!env.contains(&format!("INNSHIP_BACKUP_PUBLIC_KEY={backup}")), "{env}");
    let backup = env
        .lines()
        .find_map(|line| line.strip_prefix("INNSHIP_BACKUP_PUBLIC_KEY="))
        .unwrap()
        .to_owned();
    let pinned = || {
        Updater::new("example-app", &base, &second, "example-app/v1\n")
            .unwrap()
            .backup_key(&backup)
            .unwrap()
            .key_epoch(2)
            .current(Some("0.9.0"))
            .asset(asset)
            .install_path(&installed)
    };
    publish("1.2.0", b"three");
    assert_eq!(updater().check().unwrap().unwrap().version, "1.2.0");
    assert_eq!(pinned().check().unwrap().unwrap().version, "1.2.0");

    let thief = innship_core::SecretKey::from_seed([66; 32]);
    fs::write(dir.join("thief.pub"), thief.public().encode()).unwrap();
    let config = fs::read_to_string(dir.join("innship.toml")).unwrap();
    let output = ok(&["rotate", "--to", "thief.pub", "--backup-only", "--no-resign", "--yes"], None);
    assert!(output.contains("wrote keys/3.json"), "{output}");
    fs::write(dir.join("innship.toml"), &config).unwrap();
    let (watched, _, stderr) = innship(&["watch"], None);
    assert!(!watched && stderr.contains("the backup key has leaked"), "{stderr}");
    let error = pinned().check().unwrap_err().to_string();
    assert!(error.contains("retired by key rotation 3"), "{error}");

    let output = ok(&["backup", "rotate", "--yes"], None);
    assert!(output.contains("it replaces rotation 3"), "{output}");
    assert!(output.contains("wrote keys/4.json"), "{output}");
    let watched = ok(&["watch"], None);
    assert!(watched.contains("✓ key epoch 4") && watched.contains("rotation 3"), "{watched}");
    assert_eq!(pinned().check().unwrap().unwrap().version, "1.2.0");

    fs::write(dir.join("store/keys/5.json"), b"{}").unwrap();
    let (watched, _, stderr) = innship(&["watch"], None);
    assert!(!watched && stderr.contains("keys/5.json isn't a rotation"), "{stderr}");
    assert_eq!(updater().check().unwrap().unwrap().version, "1.2.0");
}

#[cfg(unix)]
#[test]
fn manages_the_keys_of_several_projects_in_one_file() {
    let dir = std::env::temp_dir().join(format!("innship-e2e-group-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("dist")).unwrap();
    let placeholder = innship_core::SecretKey::from_seed([1; 32]).public().encode();
    fs::write(dir.join("release.pub"), &placeholder).unwrap();
    fs::write(dir.join("backup.pub"), &placeholder).unwrap();
    fs::write(
        dir.join("innship.toml"),
        format!(
            r#"name = "suite"
public_key = "release.pub"
backup_key = "backup.pub"
storage = "file://{}"

[projects.one]
[projects.two]
name = "suite-two"

[keys]
wait = "1h"
secrets = "command"
trigger = "command"
storage_credentials = "none"
lock = "none"
backup = "file"

[keys.command]
set_secret = "mkdir -p secrets && cat > secrets/{{name}}"
trigger = 'INNSHIP_SIGNING_KEY="$(cat secrets/INNSHIP_SIGNING_KEY)" "$INNSHIP_BIN" "$INNSHIP_TASK"'

[keys.file]
path = "backup.key"
"#,
            dir.join("store").to_string_lossy()
        ),
    )
    .unwrap();
    let signing_key = || fs::read_to_string(dir.join("secrets/INNSHIP_SIGNING_KEY")).unwrap();
    let innship = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_innship"))
            .env_remove("GITHUB_ACTIONS")
            .args(args)
            .current_dir(&dir)
            .env("INNSHIP_BIN", env!("CARGO_BIN_EXE_innship"))
            .env("INNSHIP_BACKUP_PASSPHRASE", "correct horse battery staple")
            .env(
                "INNSHIP_SIGNING_KEY",
                fs::read_to_string(dir.join("secrets/INNSHIP_SIGNING_KEY")).unwrap_or_default(),
            )
            .env_remove("INNSHIP_STORAGE")
            .env_remove("INNSHIP_CONFIG")
            .output()
            .unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr),
        )
    };
    let ok = |args: &[&str]| {
        let (success, output) = innship(args);
        assert!(success, "innship {args:?}\n{output}");
        output
    };
    let publish = |project: &str, version: &str| {
        let path = dir.join("dist").join(format!("{project}-linux-x86_64.AppImage"));
        fs::write(&path, version).unwrap();
        ok(&["--project", project, "publish", "--version", version, path.to_str().unwrap()]);
    };

    let (refused, output) = innship(&["init", "--yes"]);
    assert!(!refused && output.contains("one: already has a signing key"), "{output}");
    ok(&["init", "--replace", "--yes"]);
    let first = innship_core::SecretKey::parse(&signing_key()).unwrap().public().encode();
    assert_eq!(fs::read_to_string(dir.join("release.pub")).unwrap().trim(), first);
    assert_ne!(fs::read_to_string(dir.join("backup.pub")).unwrap().trim(), placeholder);
    let config: toml::Table = fs::read_to_string(dir.join("innship.toml")).unwrap().parse().unwrap();
    assert_eq!(config["public_key"].as_str(), Some("release.pub"));
    assert_eq!(config["projects"]["one"]["epoch"].as_integer(), Some(0));
    let (unpicked, output) = innship(&["publish", "--version", "1.0.0", "x"]);
    assert!(!unpicked && output.contains("pick a project with --project: one, two"), "{output}");
    publish("one", "1.0.0");
    publish("two", "1.0.0");
    assert!(dir.join("store/one/index.json").exists() && dir.join("store/two/index.json").exists());
    let (replaced, output) = innship(&["init", "--replace", "--yes"]);
    assert!(!replaced && output.contains("has published releases"), "{output}");

    let watched = ok(&["watch"]);
    assert!(
        watched.contains("✓ one: key epoch 0") && watched.contains("✓ suite-two: key epoch 0"),
        "{watched}"
    );
    let (alone, output) = innship(&["--project", "one", "backup", "rotate", "--yes"]);
    assert!(!alone && output.contains("change them without --project"), "{output}");

    let output = ok(&["rotate", "--yes"]);
    assert!(
        output.contains("CI co-signed rotation 1 of one") && output.contains("CI co-signed rotation 1 of suite-two"),
        "{output}"
    );
    assert!(
        output.contains("one: re-signed 1 releases") && output.contains("suite-two: re-signed 1 releases"),
        "{output}"
    );
    let second = innship_core::SecretKey::parse(&signing_key()).unwrap().public().encode();
    assert_ne!(first, second);
    let env = ok(&["key", "--env"]);
    assert!(
        env.contains(&format!("INNSHIP_PUBLIC_KEY={second}")) && env.contains("INNSHIP_KEY_EPOCH=1"),
        "{env}"
    );
    let config: toml::Table = fs::read_to_string(dir.join("innship.toml")).unwrap().parse().unwrap();
    assert_eq!(config["projects"]["two"]["epoch"].as_integer(), Some(1));

    let output = ok(&["breach", "--since", "2000-01-01", "--yes"]);
    assert!(
        output.contains("wrote keys/2.json") && output.contains("suite-two: re-signed 0 releases"),
        "{output}"
    );
    let watched = ok(&["watch"]);
    assert!(watched.contains("rotation 2 takes effect"), "{watched}");
    let (resigned, output) = innship(&["resign"]);
    assert!(resigned && output.contains("one: already re-signed for key epoch 2"), "{output}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn downloads_only_the_chunks_it_lacks() {
    let project = Project::new("chunks");
    let config = project.dir.join("innship.toml");
    let text = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("{text}chunked = [\"*.squashfs\"]\n")).unwrap();
    let mut state = 5u64;
    let old: Vec<u8> = (0..(8 << 20))
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect();
    let mut new = old.clone();
    new.splice(4 << 20..4 << 20, b"a new package".iter().copied());
    project.publish("1.0.0", "base.squashfs", &old);
    project.publish("1.1.0", "base.squashfs", &new);
    let base = project.serve();

    let seed = project.dir.join("installed.squashfs");
    fs::write(&seed, &old).unwrap();
    let updater = Updater::new("example-app", &base, &project.public, CONTEXT).unwrap();
    let release = updater.signed("1.1.0").unwrap().manifest;
    let update = updater.update(&release, "base.squashfs").unwrap();
    assert!(update.chunked());

    let to = project.dir.join("new.squashfs");
    let mut last = (0, 0);
    updater
        .download_reusing(&update, &to, &[project.dir.join("missing"), seed.clone()], &mut |done, needed| {
            last = (done, needed)
        })
        .unwrap();
    assert_eq!(fs::read(&to).unwrap(), new);
    assert_eq!(last.0, last.1);
    assert!(last.1 < new.len() as u64 / 4, "downloaded {} of {}", last.1, new.len());

    let whole = project.dir.join("whole.squashfs");
    updater.download(&update, &whole).unwrap();
    assert_eq!(fs::read(&whole).unwrap(), new);

    let chunks = project.dir.join("store/chunks");
    for entry in fs::read_dir(&chunks).unwrap().flatten() {
        if entry.metadata().unwrap().len() > 1000 {
            fs::write(entry.path(), b"evil").unwrap();
        }
    }
    let tampered = project.dir.join("tampered.squashfs");
    assert!(updater.download(&update, &tampered).is_err());
    assert!(!tampered.exists());
    assert!(!project.dir.join(".tampered.squashfs.chunks").exists());
}
