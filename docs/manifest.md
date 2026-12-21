# Release format

innship keeps every release under one storage prefix, which is served read-only at the project's public URL. This page describes what's stored there and how clients decide whether to update.

## Layout

```
<prefix>/<version>/<file>                 the release's files
<prefix>/<version>/manifest.json          the release's manifest
<prefix>/<version>/manifest.json.sig      its signature
<prefix>/channels/<channel>.json          the channel's pointer
<prefix>/channels/<channel>.json.sig      its signature
<prefix>/private/<build>/...              private builds, described in private.md
```

Everything under `<version>/` is immutable and is uploaded with `Cache-Control: public, max-age=31536000, immutable`. Publishing the same version again only succeeds when the files are byte-for-byte the same, so a retried CI run is safe. Channel pointers change, so they're uploaded with `Cache-Control: public, max-age=60`.

`innship publish` uploads the files first, then the version's manifest, and the channel pointer last, so a client never sees a pointer to a release that isn't fully uploaded.

The version directory uses the canonical version: no leading `v` and no `+build` metadata. `v1.2.3+abc` is stored as `1.2.3`.

## Manifest

```json
{
  "schema": 1,
  "name": "example-app",
  "version": "1.2.3",
  "channel": "stable",
  "files": {
    "example-app-macos.dmg": {
      "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      "size": 48213504
    }
  },
  "revoked": ["1.2.1"]
}
```

`schema` is always `1` for this format. Clients refuse any other value.

`name` is the project's name from `innship.toml`. Clients refuse a manifest for a different name.

`version` is a SemVer version: `MAJOR.MINOR.PATCH` with an optional pre-release, such as `1.3.0-beta.2`. Build metadata is ignored when ordering. A release sorts above its pre-releases, and pre-releases whose last dot-separated part is a number sort by that number, so `beta.10` is newer than `beta.9`.

`build` is present only on a private build, and holds its random build id. Private builds are described in [private.md](private.md).

`channel` names the channel this pointer belongs to. A version's own manifest has no `channel`; a pointer is the same manifest with its channel set and the current revoked list. Clients refuse a pointer for a channel other than the one they follow, so a pointer can't be replayed onto another channel.

`files` maps each file name to its lowercase hex SHA-256 and its size in bytes. In a private build each file also has an `encrypted` object that says where its ciphertext is stored and how it was encrypted. File names are plain names made of letters, digits, `.`, `-`, `_` and `+`.

`revoked` lists every revoked version on every channel.

## Signatures

Each `manifest.json` has a detached signature beside it in `manifest.json.sig`. The signature is a raw 3309-byte ML-DSA-65 signature (FIPS 204, pure mode, empty FIPS 204 context) over the project's context string followed by the exact bytes of the file:

```
signature = ML-DSA-65.Sign(secret key, context || manifest bytes)
```

The context is a short string from `innship.toml`, such as `example-app/v1\n`. It ties signatures to one project, so a key shared between projects can't move a manifest from one to the other.

The secret key is the 32-byte ML-DSA key generation seed, written as base64url without padding. The public key is the 1952-byte encoded verifying key, written as standard base64. innship signs with the deterministic variant; clients verify either variant.

## Channels

A channel is a name such as `stable` or `beta` with a pointer to one release. `innship publish` points the release's channel at it, `innship promote` points another channel at an existing release, and `innship revoke` pulls a release.

Revoking adds the version to every pointer's revoked list and moves each channel that was on it to the newest earlier release that isn't revoked. The `stable` channel never falls back to a pre-release.

## When a client updates

A client following a channel moves to the pointer's release when all of these hold:

- the pointer is signed with the pinned public key and context, and is for this app and this channel;
- the release isn't revoked and has a file for this platform;
- the release is newer than the running version, or the running version is revoked;
- on `stable`, the release isn't a pre-release unless the running version is one too.

Moving off a revoked version is the only time a client goes to a lower version.
