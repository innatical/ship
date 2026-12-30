# innship

innship releases desktop apps that update themselves. It signs each release with a post-quantum key, uploads it to S3-compatible storage, and moves release channels to it. It also signs and notarizes macOS apps.

| Crate | What it is |
| --- | --- |
| `innship` | The command line tool |
| `innship-update` | The client library an app uses to update itself |
| `innship-core` | The [release format](docs/manifest.md) both of them share |

## Install

Download `innship` for your platform from the [releases](https://github.com/innatical/ship/releases), or build it:

```sh
cargo install --locked --git https://github.com/innatical/ship innship
```

## Set up a project

```sh
innship init
```

`init` makes the project's two keys and writes `innship.toml`. On GitHub, it also adds workflows to re-sign releases and to watch the keys.

- **The signing key** goes wherever CI reads its secrets, such as GitHub Actions secrets, without ever touching your disk.
- **The backup key** can retire a leaked signing key. It stays with you, such as in 1Password or the system keychain, and you write it down once.

[docs/keys.md](docs/keys.md) covers every option.

### By hand

1. Make each key with `innship keygen --out innship.key --public example-app.pub`.
2. Store the signing key as the CI secret `INNSHIP_SIGNING_KEY`, and keep the backup key away from CI.
3. Write `innship.toml`:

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

| Setting | What it is |
| --- | --- |
| `context` | Mixed into every signature so they only verify for this project. **Never change it** |
| `public_key` | The key itself, or a path relative to `innship.toml` |
| `url` | Where `storage` is served publicly |
| `[s3]` `endpoint` | The standard S3 endpoint for the region if you leave it out |
| `[assets]` | The files every release needs. `innship publish` refuses a release that's missing any |

These are optional:

```toml
lifetime = "30d"
backup_key = "example-app-backup.pub"

[channels.beta]
includes = ["stable"]
```

| Setting | What it does |
| --- | --- |
| `lifetime` | Makes channel pointers and the release list expire unless `innship refresh` re-signs them, so a mirror can't keep serving a stale release |
| `backup_key` | Names the backup public key, which can move the project to a new signing key |
| `includes` | Makes a channel also take other channels' releases when they're newer |

### Chunked files

Big files that change a little from one release to the next, such as disk images, can be stored in chunks:

```toml
chunked = ["*.squashfs"]
```

- `innship publish` splits each matching file into chunks of about 512 KB and uploads only the ones storage doesn't already have.
- A client passes its older copy to `download_reusing`, which downloads only the chunks that changed.
- Chunked files aren't attached to GitHub releases, and private builds can't have them.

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

| A project's | Defaults to |
| --- | --- |
| `storage`, `url` | `<storage>/<id>` and `<url>/<id>` |
| `name` | Its id |
| `context` | `<name>/v1\n` |
| `lifetime` | The one at the top of the file |
| `[assets]`, `[channels]` | The ones at the top of the file. Its own are added to those |

- `publish`, `promote` and `revoke` work on one project, so they need `--project installer` or `INNSHIP_PROJECT=installer`.
- `status`, `refresh` and the key commands go through every project unless `--project` picks one.

### Secrets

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

**On your own machine, R2 storage needs no S3 credentials.** Without `AWS_ACCESS_KEY_ID`, innship reaches an R2 bucket through the Cloudflare API, with `CLOUDFLARE_API_TOKEN` or your `wrangler login`. That API takes files up to 300 MiB, so publishing bigger ones still needs S3 credentials.

## Commands

```sh
innship publish --version v1.2.0 dist/*            # upload, sign, and point stable at 1.2.0
innship publish --version v1.3.0-beta.1 dist/*     # pre-releases go to beta unless --channel says otherwise
innship promote 1.3.0-beta.1 --to canary           # point another channel at a published release
innship revoke 1.2.0                               # pull 1.2.0 and move its channels back
innship revoke --below 1.2.0                       # pull everything older than 1.2.0
innship delete 1.3.0-beta.1                        # revoke it and delete its files, so the version can be reused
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

- **To take a release back, revoke it.** Clients on a revoked version move to their channel's release even when it's older. Otherwise they only move forward.
- **Only reuse a version that few people have installed.** A deleted version stays revoked until you publish it again. A client that didn't check for updates in between keeps the old files until the next version.
- `publish` and `promote` refuse to move a channel to an older release, or a pre-release onto `stable`, unless you pass `--force`.
- `publish --github-release <tag>` also attaches the files and signed manifest to a GitHub release. The manifest is named `<name>-manifest.json`, so several projects can share one release.
- Every change also rewrites `index.json`, a signed list of every public release and the channels it has been on.

### AppImages on innaticalOS

innaticalOS checks who made an AppImage by asking the website it names, at `/.well-known/innos-apps.json`.

1. Run `innship innos <id>` after every `publish` and `revoke`. It writes the list beside `index.json`, with the AppImages of every public release that isn't revoked.
2. Serve the list from that address, or redirect to it.

If you publish some other way, name the files and innship adds them to a local `innos-apps.json` instead.

`--sign` also signs each file with `INNSHIP_SIGNING_KEY`. innaticalOS then only gives an update the app's files if a key it has already seen for the app signed it.

- **You can start signing later, but you can't stop.**
- After `innship rotate`, you also have to sign with the old key until people have updated. Don't use `--sign` if you might not have it.

[Verified apps](https://github.com/innatical/os/blob/main/docs/apps/verified-apps.md) has the rest of the setup.

### Sharing your Developer ID certificate

`innship macos share` exports the Developer ID Application certificate and private key from this Mac's keychain and sets them as GitHub Actions secrets with `gh`. Run it again after you renew the certificate.

If the keychain has several, it asks which one to use, or you can pass a serial number with `--identity`. Every repository gets its own random password, which isn't shown or saved anywhere else.

```toml
[macos]
repos = ["acme/editor", "acme/player"]
environment = "release"            # optional, a deployment environment to keep the secrets in
certificate = "APPLE_CERTIFICATE"  # the default; the password goes in APPLE_CERTIFICATE_PASSWORD
```

On the command line, repositories replace that list, and `--env` and `--secret` replace the other two. innship lists what it will replace and asks first.

If CI runs an older innship, update it before adding `[macos]`, because older versions refuse settings they don't know.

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

A private build is served from the same public storage, but encrypted, so only users your backend approves can install it. Publish one with `innship publish --private`, or mark a channel as always private:

```toml
[channels.testers-q7x2]
private = true
```

1. Make a secret with `innship keygen --content`.
2. Give it to CI as `INNSHIP_CONTENT_SECRET`, and to your backend.
3. Have the backend decide who may have a build, and return its key.
4. Give the updater a key provider that asks for it:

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

| Call | What it does |
| --- | --- |
| `tidy` | Removes what the last update left behind, since Windows can't delete a running executable. Call it on start |
| `check` | Reads the signed pointer for the channel, which is `stable` unless you call `.channel()` |
| `prepare` | Downloads the file for this platform, checks its size and SHA-256, and stages it beside the app |
| `apply` | Swaps the update in and starts it with `--updated`, so a single-instance app knows not to hand off to the copy that's quitting |

On macOS, `prepare` takes the `.app` out of a `.dmg` or `.zip`. With `.team()`, it also checks that the app is signed by that Developer ID team.

| Platform | What's replaced | Default file |
| --- | --- | --- |
| macOS | The `.app` bundle | `<name>-macos.dmg` |
| Windows | The executable | `<name>-windows-<arch>.exe` |
| Linux | The AppImage named by `$APPIMAGE` | `<name>-linux-<arch>.AppImage` |

- `.asset()` picks another file.
- A build without a version never updates, so development builds stay put.
- `.state_dir()` remembers the newest pointer the app has trusted, and refuses older ones that a mirror or attacker might replay.
- `.backup_key()` makes it follow [key rotations](docs/keys.md#pinning-keys-in-builds).

### Requirements and the release list

A release can require versions of things on the machine with `--requires name=version`, and carry signed details with `--meta name=value`. A client says what it has with `.provides()`, and can filter on anything else with `.accept()`:

```rust
let updater = updater
    .provides("os", os_version)?
    .accept(|release| release.meta.get("protocol").and_then(|p| p.as_u64()).is_some_and(|p| (2..=4).contains(&p)));
```

When the channel's release doesn't qualify, the client picks the newest one on the channel that does, so older machines keep getting updates they can run.

Apps that install updates their own way can use these:

| Call | What it does |
| --- | --- |
| `newest()` | Finds the release |
| `update()` | Picks one of its files |
| `download()` | Fetches that file and checks it against its signed hash |
| `releases()` | Returns the whole list, for example to offer a choice of versions |

## Keys

The signing key lives in CI, and the backup key lives only with you. A breach of either alone can't take over the project's updates.

- **If the signing key leaks,** run `innship breach`. It retires the key along with what it published.
- **If the backup key leaks,** run `innship backup rotate` to replace it.

[docs/keys.md](docs/keys.md) has the details, including how to watch for rotations you didn't write.

## License

Licensed under the [MIT license](LICENSE).
