# innship

innship releases desktop apps that update themselves. It signs each release with a post-quantum key, uploads it to S3-compatible storage, and moves release channels forward, sideways or back. It also signs and notarizes macOS apps, so one tool covers a release from the build to the user's machine.

The repository has three crates:

- `innship` is the `innship` command line tool.
- `innship-update` is the client library an app uses to update itself.
- `innship-core` holds the release format both of them share.

The release format is described in [docs/manifest.md](docs/manifest.md).

## Install

Download `innship` for your platform from the [releases](https://github.com/innatical/ship/releases), or build it:

```sh
cargo install --locked --git https://github.com/innatical/ship innship
```

## Set up a project

```sh
innship init
```

`init` makes the project's two keys and puts each where it belongs. The signing key goes wherever CI reads its secrets, such as GitHub Actions secrets or a 1Password vault, without ever touching your disk. The backup key, which can retire a leaked signing key, stays with you, such as in 1Password or the system keychain, and you write it down once. Then `init` writes `innship.toml`, and on GitHub, workflows to re-sign releases and to watch the keys. [docs/keys.md](docs/keys.md) covers every option.

To do it by hand instead, make each key with `innship keygen --out innship.key --public example-app.pub`, store the signing key as the CI secret `INNSHIP_SIGNING_KEY`, keep the backup key away from CI, and write `innship.toml` yourself:

```toml
name = "example-app"
context = "example-app/v1\n"
public_key = "example-app.pub"
storage = "s3://releases/example-app"
url = "https://downloads.example.com/example-app"

[s3]
endpoint = "https://storage.example.com"
region = "auto"

[assets]
macos = "example-app-macos.dmg"
windows-x86_64 = "example-app-windows-x86_64.exe"
linux-x86_64 = "example-app-linux-x86_64.AppImage"
linux-aarch64 = "example-app-linux-aarch64.AppImage"
```

Three settings are optional. `lifetime = "30d"` makes channel pointers and the release list expire unless `innship refresh` re-signs them, so a mirror can't keep serving a stale release forever. `backup_key` names the backup public key, which can move the project to a new signing key. A channel can include others, so it also takes their releases when they're newer:

```toml
lifetime = "30d"
backup_key = "example-app-backup.pub"

[channels.beta]
includes = ["stable"]
```

`context` is mixed into every signature so they only verify for this project. Pick it once and never change it. `public_key` can be the key itself or a path relative to `innship.toml`. `url` is where `storage` is served publicly. When `[assets]` is set, `innship publish` refuses a release that's missing any of them. Without an `[s3]` endpoint, innship uses the standard S3 endpoint for the configured region.

### Chunked files

Big files that change a little from one release to the next, such as disk images, can be stored in chunks:

```toml
chunked = ["*.squashfs"]
```

`innship publish` splits each matching file into chunks of about 512 KB, cut by its content, and uploads only the chunks storage doesn't already have. The release's manifest points at the file's chunk list instead of a copy of the file. A client that has an older copy passes it to `download_reusing`, which rebuilds the new file from the chunks the old one shares with it and downloads only the rest. Chunked files aren't attached to GitHub releases, and private builds can't have them.

### Several projects in one file

The parts of one product, such as a server, a desktop app and an installer, can live in one `innship.toml` and share its keys and settings. Each table under `[projects]` is a project of its own:

```toml
name = "example-suite"
public_key = "example-suite.pub"
backup_key = "example-suite-backup.pub"
storage = "s3://releases/example-suite"
url = "https://downloads.example.com/example-suite"
lifetime = "30d"

[projects.server]
name = "example-server"

[projects.installer]
name = "example-installer"

[projects.installer.assets]
macos = "example-installer-macos.dmg"
```

A project is stored under `<storage>/<id>` and served from `<url>/<id>`, unless it sets its own `storage` and `url`. Its `name` defaults to its id and its `context` to `<name>/v1\n`. It can also set its own `lifetime`, and its `[assets]` and `[channels]` add to those at the top of the file. Commands that work on one project, such as `publish`, `promote` and `revoke`, need `--project installer` or `INNSHIP_PROJECT=installer`. `status`, `refresh` and the key commands go through every project unless `--project` picks one.

Secrets only come from the environment:

| Variable | Used for |
| --- | --- |
| `INNSHIP_SIGNING_KEY` | Signing manifests and files |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | S3 storage |
| `INNSHIP_S3_ENDPOINT` | Overrides the S3 endpoint in `innship.toml` |
| `INNSHIP_STORAGE` | Overrides `storage` in `innship.toml` |
| `INNSHIP_CONTENT_SECRET` | Encrypting private builds and deriving their keys |
| `INNSHIP_BACKUP_KEY` | The backup key, when `backup = "env"`; on your own machine and never in CI |
| `INNSHIP_BACKUP_PASSPHRASE` | The passphrase of the backup key file, when `backup = "file"` |
| `CLOUDFLARE_API_TOKEN` | Replacing R2 credentials and setting the bucket lock, on your own machine, and reaching R2 storage without S3 credentials |
| `GH_TOKEN` or `GITHUB_TOKEN` | `--github-release`, through the `gh` command |
| `INNSHIP_APPLE_CERTIFICATE`, `INNSHIP_APPLE_CERTIFICATE_PASSWORD` | A base64 Developer ID `.p12` and its password |
| `INNSHIP_APPLE_IDENTITY` | The signing identity, set by `innship macos keychain` |
| `INNSHIP_APPLE_API_KEY`, `INNSHIP_APPLE_API_KEY_ID`, `INNSHIP_APPLE_API_ISSUER` | An App Store Connect API key for notarization, as the `.p8` contents or a path |
| `INNSHIP_APPLE_NOTARY_PROFILE` | A notarytool keychain profile, instead of the API key |

On your own machine, R2 storage needs no S3 credentials. When the S3 endpoint is an R2 one and `AWS_ACCESS_KEY_ID` isn't set, innship reaches the bucket through the Cloudflare API instead, with `CLOUDFLARE_API_TOKEN` or else the account you're signed in to with `wrangler login`. That way `innship status`, `rotate` and the other commands work without a key in your shell. The Cloudflare API takes files up to 300 MiB, so publishing bigger files still needs S3 credentials.

## Commands

```sh
innship publish --version v1.2.0 dist/*            # upload, sign, and point stable at 1.2.0
innship publish --version v1.3.0-beta.1 dist/*     # pre-releases go to beta unless --channel says otherwise
innship promote 1.3.0-beta.1 --to canary           # point another channel at a published release
innship revoke 1.2.0                               # pull 1.2.0 and move its channels back
innship revoke --below 1.2.0                       # pull everything older than 1.2.0
innship status                                     # show channels and versions
innship refresh                                    # re-sign pointers before they expire
innship init                                       # make the keys and put each where it belongs
innship breach --since 2026-12-20T14:30Z           # retire a leaked signing key and what it published
innship rotate                                     # move to a new signing key on schedule
innship resign                                     # in CI: re-sign what a rotation kept, with the new key
innship cosign                                     # in CI: co-sign a drafted rotation with the current key
innship watch                                      # fail if the keys aren't as innship.toml expects
innship key --env                                  # the keys a build should pin
innship backup check                               # make sure the backup key is where it should be
innship publish --version v2.0.0-rc.1 --channel testers-q7x2 --private dist/*   # an encrypted private build
innship publish --version v1.4.0 --requires os=14.0.0 --meta protocol=3 dist/*  # signed requirements and details
innship publish --version v1.4.0 --channel beta --from 0.0.0-dev.81          # a published build under a new version

innship sign file.tar.gz                           # write file.tar.gz.sig
innship verify file.tar.gz                         # check it

innship innos com.acme.editor                      # let innaticalOS check that your published AppImages are yours
innship innos com.acme.editor dist/*.AppImage      # the same, adding files to a local innos-apps.json

innship macos share acme/editor acme/player        # give repositories your Developer ID certificate
innship macos keychain                             # import the certificate into a temporary keychain
innship macos sign target/Example.app              # codesign with hardened runtime and a timestamp
innship macos notarize example-app-macos.dmg       # notarize, staple and check
```

Every change also rewrites `index.json`, a signed list of every public release and the channels it has been on.

Clients only move forward, so `publish` and `promote` refuse to move a channel to an older release or a pre-release onto `stable` unless you pass `--force`. Revoking is the way to take a release back: clients on a revoked version move to their channel's release even when it's older. Add `--github-release <tag>` to `publish` to attach the files and signed manifest to a GitHub release too. The manifest is attached as `<name>-manifest.json`, so several projects can share one GitHub release.

### AppImages on innaticalOS

innaticalOS checks who made an AppImage by asking the website it names, at `/.well-known/innos-apps.json`. Run `innship innos <id>` after publishing to write that list beside `index.json`, then serve it or redirect to it from that address. It lists the AppImages of every public release that isn't revoked, so run it after `revoke` too. If you publish some other way, name the files and innship adds them to a local `innos-apps.json` instead.

`--sign` also signs each file with `INNSHIP_SIGNING_KEY`. From then on, innaticalOS only gives an update the app's files when a key it has already seen for the app signed it. After `innship rotate`, that means also signing with the old key until people have updated, so don't use it if you might not have the old key. You can start signing later, but you can't stop. [Verified apps](https://github.com/innatical/os/blob/main/docs/desktop/verified-apps.md) has the rest of the setup.

### Sharing your Developer ID certificate

`innship macos share` exports the Developer ID Application certificate and private key from this Mac's keychain and sets them as GitHub Actions secrets with `gh`. Every repository gets its own random password, which isn't shown or saved anywhere else. Run it again after you renew the certificate. If the keychain has several, it asks which one to use, or you can pass its serial number with `--identity`.

```toml
[macos]
repos = ["acme/editor", "acme/player"]
environment = "release"            # optional, a deployment environment to keep the secrets in
certificate = "APPLE_CERTIFICATE"  # the default; the password goes in APPLE_CERTIFICATE_PASSWORD
```

Repositories you name on the command line replace that list, and `--env` and `--secret` replace the other two. innship lists what it will replace and asks first. macOS may also ask before it lets the key out. If CI runs an older innship, update it before adding `[macos]`, because versions before this command refuse settings they don't know.

## GitHub Action

The action installs `innship` on the runner and runs it with your arguments, which bash reads, so quotes and globs work.

```yaml
- uses: innatical/ship@v0
  with:
    args: publish --version ${{ github.ref_name }} dist/*
```

`version` picks the innship release to install and defaults to `latest`. To install `innship` without running it, use `innatical/ship/setup@v0`.

### A complete release workflow

This workflow builds an app on all three platforms, signs and notarizes the macOS build, and publishes everything when a `v*` tag is pushed. Pin `innatical/ship` to a commit SHA in your own workflows.

```yaml
name: Release

on:
  push:
    tags: ["v*"]

permissions:
  contents: read

env:
  APP_VERSION: ${{ github.ref_name }}

jobs:
  macos:
    runs-on: macos-latest
    steps:
      - uses: actions/checkout@v5
      - uses: innatical/ship/setup@v0
      - run: innship macos keychain
        env:
          INNSHIP_APPLE_CERTIFICATE: ${{ secrets.APPLE_CERTIFICATE }}
          INNSHIP_APPLE_CERTIFICATE_PASSWORD: ${{ secrets.APPLE_CERTIFICATE_PASSWORD }}
      - run: ./scripts/bundle.sh # builds target/Example.app
      - run: innship macos sign target/Example.app
      - run: |
          hdiutil create -volname Example -srcfolder target/Example.app -ov -format UDZO example-app-macos.dmg
          innship macos sign example-app-macos.dmg
      - run: innship macos notarize example-app-macos.dmg
        env:
          INNSHIP_APPLE_API_KEY: ${{ secrets.APPLE_API_KEY }}
          INNSHIP_APPLE_API_KEY_ID: ${{ secrets.APPLE_API_KEY_ID }}
          INNSHIP_APPLE_API_ISSUER: ${{ secrets.APPLE_API_ISSUER }}
      - uses: actions/upload-artifact@v4
        with:
          name: example-app-macos
          path: example-app-macos.dmg

  windows:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v5
      - run: cargo build --release --locked
      - run: cp target/release/example-app.exe example-app-windows-x86_64.exe
        shell: bash
      - uses: actions/upload-artifact@v4
        with:
          name: example-app-windows
          path: example-app-windows-x86_64.exe

  linux:
    strategy:
      matrix:
        include:
          - { arch: x86_64, runner: ubuntu-22.04 }
          - { arch: aarch64, runner: ubuntu-22.04-arm }
    runs-on: ${{ matrix.runner }}
    steps:
      - uses: actions/checkout@v5
      - run: ./scripts/appimage.sh # builds example-app-linux-<arch>.AppImage
      - uses: actions/upload-artifact@v4
        with:
          name: example-app-linux-${{ matrix.arch }}
          path: example-app-linux-${{ matrix.arch }}.AppImage

  publish:
    needs: [macos, windows, linux]
    runs-on: ubuntu-latest
    environment: release
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@v5
      - uses: actions/download-artifact@v5
        with:
          path: dist
          merge-multiple: true
      - uses: innatical/ship@v0
        with:
          args: publish --version ${{ github.ref_name }} --github-release ${{ github.ref_name }} dist/*
        env:
          INNSHIP_SIGNING_KEY: ${{ secrets.INNSHIP_SIGNING_KEY }}
          AWS_ACCESS_KEY_ID: ${{ secrets.S3_ACCESS_KEY_ID }}
          AWS_SECRET_ACCESS_KEY: ${{ secrets.S3_SECRET_ACCESS_KEY }}
          GH_TOKEN: ${{ github.token }}
```

Build the app with `APP_VERSION` so it knows its own version, for example with `option_env!("APP_VERSION")`.

## Private releases

A private build is served from the same public storage, but encrypted, so only users your backend approves can install it. `innship publish --private` encrypts every file with a key derived from `INNSHIP_CONTENT_SECRET` and stores it under an opaque path, and channels marked `private = true` in `innship.toml` are always published this way:

```toml
[channels.testers-q7x2]
private = true
```

Make the secret with `innship keygen --content` and give it to CI and to your backend. The backend decides who may have a build and returns its key, and the app hands the updater a key provider that asks for it:

```rust
let updater = updater.channel("testers-q7x2").key_provider(|request| {
    Ok(my_backend::build_key(request.build)?)
});
```

The format, the key derivation and what the backend has to do are in [docs/private.md](docs/private.md).

## The update client

Add `innship-update` to the app and check for updates in the background:

```rust
use innship_update::Updater;

const PUBLIC_KEY: &str = include_str!("../example-app.pub");

fn update() -> Result<(), innship_update::Error> {
    let updater = Updater::new("example-app", "https://downloads.example.com/example-app", PUBLIC_KEY, "example-app/v1\n")?
        .current(option_env!("APP_VERSION"))
        .team("ABCDE12345");
    updater.tidy();
    if let Some(update) = updater.check()? {
        let staged = updater.prepare(&update)?;
        updater.apply(&staged)?;
        std::process::exit(0);
    }
    Ok(())
}
```

`check` reads the signed pointer for the channel, which is `stable` unless you call `.channel()`. `prepare` downloads the release file for this platform, checks its size and SHA-256 and stages it beside the app. On macOS it takes the `.app` out of a `.dmg` or `.zip` and, when you set `.team()`, checks that it's signed by that Developer ID team. `apply` swaps the update in and starts it with `--updated`, so a single-instance app knows not to hand off to the copy that's quitting. Call `tidy` on start to remove what the last update left behind, since Windows can't delete a running executable.

### Requirements and the release list

A release can require versions of things on the machine with `--requires name=version`, and carry signed details with `--meta name=value`. A client says what it has with `.provides()` and can filter on anything else with `.accept()`. When the channel's release doesn't qualify, the client searches the release list for the newest one on the channel that does, so older machines keep getting the updates they can run:

```rust
let updater = updater
    .provides("os", os_version)?
    .accept(|release| release.meta.get("protocol").and_then(|p| p.as_u64()).is_some_and(|p| (2..=4).contains(&p)));
```

Apps that install updates their own way call `newest()` for the release, `update()` for one of its files and `download()` to fetch it checked against its signed hash. `releases()` returns the whole list, for example to offer a choice of versions.

Give the updater a state directory with `.state_dir()` and it remembers the newest pointer it has trusted, refusing older ones a mirror or attacker might replay. Give it the backup public key with `.backup_key()` and it follows key rotations, as described below.

The app replaced is the `.app` bundle on macOS, the AppImage named by `$APPIMAGE` on Linux, and the executable on Windows. The default file for each platform is `<name>-macos.dmg`, `<name>-windows-<arch>.exe` or `<name>-linux-<arch>.AppImage`, and `.asset()` picks another. A build without a version never updates, so development builds stay put.

## Keys

The signing key lives in CI, and the backup key lives only with you, so a breach of either alone can't take over the project's updates. If CI leaks the signing key, one command retires it:

```sh
innship breach --since 2026-12-20T14:30Z
```

It makes a new signing key and stores it for CI, writes a rotation signed with the backup key that drops every release uploaded since the leak, replaces CI's storage credentials, and has CI re-sign what's left. Clients that know the backup key stop trusting the old key as soon as the rotation is written, and trust the new one after a three-day wait.

That wait is what makes a leaked backup key recoverable too. A rotation signed with only the backup key pauses updates until it has waited, and one co-signed by CI's current signing key replaces it before then. So if the backup key leaks, `innship backup rotate` moves to a new one with CI's co-signature, and whoever has the old one can only pause updates for a while.

Rotations are files under `keys/` that never change, and `innship init` protects that prefix in storage where it can, such as with an R2 bucket lock. `innship watch`, run every hour in CI, fails if a rotation appears that you didn't write. [docs/keys.md](docs/keys.md) covers every provider, backing up the backup key, and what to do when something leaks.

The updater looks for new rotations before it trusts anything signed, and remembers the newest keys in its state directory. Builds should pin the current keys, which `innship key --env` prints:

```rust
let updater = Updater::new("example-app", URL, env!("INNSHIP_PUBLIC_KEY"), "example-app/v1\n")?
    .backup_key(env!("INNSHIP_BACKUP_PUBLIC_KEY"))?
    .key_epoch(env!("INNSHIP_KEY_EPOCH").parse().unwrap())
    .rotation_wait(Duration::from_secs(env!("INNSHIP_ROTATION_WAIT").parse().unwrap()));
```

## License

Licensed under the [MIT license](LICENSE).
