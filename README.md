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

Make a signing key. The secret key goes to a private file and the public key is printed.

```sh
innship keygen --out innship.key --public example-app.pub
```

Store the contents of `innship.key` as a CI secret named `INNSHIP_SIGNING_KEY`, then delete the file. Commit the public key and pin it in your app.

Add a `innship.toml` beside it:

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

`context` is mixed into every signature so they only verify for this project. Pick it once and never change it. `public_key` can be the key itself or a path relative to `innship.toml`. `url` is where `storage` is served publicly. When `[assets]` is set, `innship publish` refuses a release that's missing any of them. Without an `[s3]` endpoint, innship uses the standard S3 endpoint for the configured region.

Secrets only come from the environment:

| Variable | Used for |
| --- | --- |
| `INNSHIP_SIGNING_KEY` | Signing manifests and files |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | S3 storage |
| `INNSHIP_S3_ENDPOINT` | Overrides the S3 endpoint in `innship.toml` |
| `INNSHIP_STORAGE` | Overrides `storage` in `innship.toml` |
| `INNSHIP_CONTENT_SECRET` | Encrypting private builds and deriving their keys |
| `GH_TOKEN` or `GITHUB_TOKEN` | `--github-release`, through the `gh` command |
| `INNSHIP_APPLE_CERTIFICATE`, `INNSHIP_APPLE_CERTIFICATE_PASSWORD` | A base64 Developer ID `.p12` and its password |
| `INNSHIP_APPLE_IDENTITY` | The signing identity, set by `innship macos keychain` |
| `INNSHIP_APPLE_API_KEY`, `INNSHIP_APPLE_API_KEY_ID`, `INNSHIP_APPLE_API_ISSUER` | An App Store Connect API key for notarization, as the `.p8` contents or a path |
| `INNSHIP_APPLE_NOTARY_PROFILE` | A notarytool keychain profile, instead of the API key |

## Commands

```sh
innship publish --version v1.2.0 dist/*            # upload, sign, and point stable at 1.2.0
innship publish --version v1.3.0-beta.1 dist/*     # pre-releases go to beta unless --channel says otherwise
innship promote 1.3.0-beta.1 --to canary           # point another channel at a published release
innship revoke 1.2.0                               # pull 1.2.0 and move its channels back
innship status                                     # show channels and versions
innship publish --version v2.0.0-rc.1 --channel testers-q7x2 --private dist/*   # an encrypted private build

innship sign file.tar.gz                           # write file.tar.gz.sig
innship verify file.tar.gz                         # check it

innship macos keychain                             # import the certificate into a temporary keychain
innship macos sign target/Example.app              # codesign with hardened runtime and a timestamp
innship macos notarize example-app-macos.dmg       # notarize, staple and check
```

Clients only move forward, so `publish` and `promote` refuse to move a channel to an older release or a pre-release onto `stable` unless you pass `--force`. Revoking is the way to take a release back: clients on a revoked version move to their channel's release even when it's older. Add `--github-release <tag>` to `publish` to attach the files and signed manifest to a GitHub release too.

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

The app replaced is the `.app` bundle on macOS, the AppImage named by `$APPIMAGE` on Linux, and the executable on Windows. The default file for each platform is `<name>-macos.dmg`, `<name>-windows-<arch>.exe` or `<name>-linux-<arch>.AppImage`, and `.asset()` picks another. A build without a version never updates, so development builds stay put.

## License

Licensed under the [MIT license](LICENSE).
