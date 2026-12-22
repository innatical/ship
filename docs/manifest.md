# Release format

innship keeps every release under one storage prefix, which is served read-only at the project's public URL. This page describes what's stored there and how clients decide whether to update.

## Layout

```
<prefix>/<version>/<file>                 the release's files
<prefix>/<version>/manifest.json          the release's manifest
<prefix>/<version>/manifest.json.sig      its signature
<prefix>/channels/<channel>.json          the channel's pointer
<prefix>/channels/<channel>.json.sig      its signature
<prefix>/index.json                       every public release and the channels it has been on
<prefix>/index.json.sig                   its signature
<prefix>/keys/<epoch>.json                a key rotation
<prefix>/keys/<epoch>.json.sig            its signature with the backup key
<prefix>/keys/<epoch>.json.cosig          its signature with the signing key, when it has one
<prefix>/drafts/keys/<epoch>.json         a rotation waiting for CI's co-signature
<prefix>/private/<build>/...              private builds, described in private.md
<prefix>/chunks/<sha256>                  a chunk of a chunked file, or a chunk list
```

Everything under `<version>/`, `chunks/` and `keys/` is immutable and is uploaded with `Cache-Control: public, max-age=31536000, immutable`. Publishing the same version again only succeeds when the files are byte-for-byte the same, so a retried CI run is safe. Manifest signatures, channel pointers and the index change when they're re-signed, so they're uploaded with `Cache-Control: public, max-age=60`.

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
  "requires": { "os": "14.0.0" },
  "meta": { "protocol": 3 },
  "revoked": ["1.2.1"],
  "revoked_below": "1.0.0",
  "issued": 1797811200,
  "expires": 1800403200
}
```

`schema` is always `1` for this format. Clients refuse any other value.

`name` is the project's name from `innship.toml`. Clients refuse a manifest for a different name.

`version` is a SemVer version: `MAJOR.MINOR.PATCH` with an optional pre-release, such as `1.3.0-beta.2`. Build metadata is ignored when ordering. A release sorts above its pre-releases, and pre-releases whose last dot-separated part is a number sort by that number, so `beta.10` is newer than `beta.9`.

`build` is present only on a private build, and holds its random build id. Private builds are described in [private.md](private.md).

`channel` names the channel this pointer belongs to. A version's own manifest has no `channel`; a pointer is the same manifest with its channel set and the current revoked list. Clients refuse a pointer for a channel other than the one they follow, so a pointer can't be replayed onto another channel.

`files` maps each file name to its lowercase hex SHA-256 and its size in bytes. In a private build each file also has an `encrypted` object that says where its ciphertext is stored and how it was encrypted. File names are plain names made of letters, digits, `.`, `-`, `_` and `+`.

A file can have `chunks`, the SHA-256 and size of its chunk list, instead of being stored under `<version>/`. See [Chunked files](#chunked-files).

`requires` maps names to the oldest version of each that the release runs on. A client that doesn't provide a name, or provides an older version, can't run the release. Names are lowercase letters, digits, `-` and `_`.

`meta` holds anything else the publisher wants signed with the release. innship never reads it.

`revoked` lists every revoked version on every channel, and every version below `revoked_below` is revoked too.

`issued` and `expires` are Unix times on pointers and the index. `expires` is only there when `lifetime` is set. A client refuses an expired one, and with a state directory, one issued before the newest it has trusted.

## Chunked files

A chunked file is stored as chunks cut by content-defined chunking. Each chunk is stored at `chunks/<sha256>`, named by the SHA-256 of its bytes, and is shared by every release that has it. The chunk list is stored the same way, under its own SHA-256:

```
innship-chunks 1\n
then, for each chunk in order: its 32-byte SHA-256, then its size as a 4-byte little-endian number
```

The manifest signs the chunk list's hash, and the list's sizes add up to the file's `size`. A client checks the list, each chunk and the whole file against their hashes. Chunks it already has in other files on disk don't need downloading, because the same bytes always split into the same chunks.

Chunks are cut with a gear hash over the bytes. A chunk is between 128 KiB and 2 MiB long, and about 512 KiB on average. The gear table, masks and bounds are part of the format and are fixed in `innship-core`'s `chunks` module.

## Index

`index.json` has the same `schema`, `name`, `revoked`, `revoked_below`, `issued` and `expires` as a pointer, and two more fields. `channels` maps each channel to the public release it's on. `releases` lists every public release, newest first, as its manifest plus `channels`, the channels that have ever pointed at it. Private builds are never listed.

A client on a channel can run a listed release when it has been on that channel, isn't revoked, and its requirements are met. It picks the newest such release that the rules below let it move to.

## Key rotation

A rotation names the key that signs the project's releases from its epoch on, and retires every earlier key. The project's first key, the one in `innship.toml`, is epoch 0, and rotations count up from 1:

```json
{
  "schema": 1,
  "name": "example-app",
  "epoch": 1,
  "key": "<base64 public key>",
  "issued": 1797811200,
  "releases": { "1.2.3/manifest.json": "<sha256 of the manifest>" }
}
```

`releases` lists every release manifest the new key may re-sign, by its storage key and SHA-256. `innship resign` re-signs exactly these, revokes any other public version and rebuilds the channel pointers and the index from them.

A rotation can also carry `backup`, a new backup public key, which signs every rotation after it. `innship backup rotate` writes one that keeps the signing key, with no `releases`, and `innship resign` ignores it.

A rotation is always signed with the backup key over the project's context followed by `key-rotation\n`, so no release signature can pass as one. It may also be co-signed with the signing key over the context followed by `key-rotation-cosign\n`, in `.cosig`. It's written once and never changed: the signatures first, then the rotation.

A client that knows the backup key walks the rotations before it trusts anything signed. Starting after the newest epoch it trusts, it fetches `keys/<epoch>.json` for each epoch in turn until one is missing, then goes through them in order:

- A rotation the trusted backup key signed and the trusted signing key co-signed takes effect at once, and replaces any rotation still waiting.
- A rotation only the trusted backup key signed waits. While it does, the client trusts no signing key at all. A later one only the backup key signed replaces it and starts the wait again.
- A waiting rotation takes effect once it has waited, by default three days from when the client first saw it, before the rotations after it are checked against the keys it names.
- Any other file is skipped, so writing junk at an epoch can't block a later rotation.

Taking effect means moving to the rotation's key, and to its new backup key if it has one. With a state directory, the client remembers the newest keys and epoch it reached and when it first saw each waiting rotation. An app can pin a newer key and its epoch with `key_epoch`, and the client never follows a rotation at or below that epoch.

## Signatures

Each `manifest.json` has a detached signature beside it in `manifest.json.sig`. The signature is a raw 3309-byte ML-DSA-65 signature (FIPS 204, pure mode, empty FIPS 204 context) over the project's context string followed by the exact bytes of the file:

```
signature = ML-DSA-65.Sign(secret key, context || manifest bytes)
```

The context is a short string from `innship.toml`, such as `example-app/v1\n`. It ties signatures to one project, so a key shared between projects can't move a manifest from one to the other.

The secret key is the 32-byte ML-DSA key generation seed, written as base64url without padding. The public key is the 1952-byte encoded verifying key, written as standard base64. innship signs with the deterministic variant; clients verify either variant.

## Channels

A channel is a name such as `stable` or `beta` with a pointer to one release. `innship publish` points the release's channel at it, `innship promote` points another channel at an existing release, and `innship revoke` pulls a release.

Revoking adds the version to every pointer's revoked list and moves each channel that was on it to the newest earlier release that isn't revoked. The `stable` channel never falls back to a pre-release. `innship revoke --below` raises `revoked_below` and moves each channel on a revoked version to the newest release it has carried that isn't.

A channel that includes others in `innship.toml` moves along when one of them moves to a newer release than it's on.

## When a client updates

A client following a channel moves to the pointer's release when all of these hold:

- the pointer is signed with the pinned public key and context, is for this app and this channel, and is fresh;
- the release isn't revoked, has a file for this platform, and its requirements are met;
- the release is newer than the running version, or the running version is revoked;
- on `stable`, the release isn't a pre-release unless the running version is one too.

When the pointer's release fails only the requirements, the client looks in the index instead.

Moving off a revoked version is the only time a client goes to a lower version.
