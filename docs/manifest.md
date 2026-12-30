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

| Files | `Cache-Control` |
| --- | --- |
| Everything under `<version>/`, `chunks/` and `keys/`, which never changes | `public, max-age=31536000, immutable` |
| Manifest signatures, channel pointers and the index, which change when they're re-signed | `public, max-age=60` |

- `innship publish` uploads the files first, then the version's manifest, and the channel pointer last. A client never sees a pointer to a release that isn't fully uploaded.
- Publishing the same version again only succeeds when the files are byte-for-byte the same, so a retried CI run is safe.
- The version directory has no leading `v` and no `+build` metadata. `v1.2.3+abc` is stored as `1.2.3`.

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

A version's own manifest has no `channel`. A channel's pointer is the same manifest with its `channel` set and the current revoked list.

| Field | What it holds | What clients do |
| --- | --- | --- |
| `schema` | Always `1` for this format | Refuse any other value |
| `name` | The project's name from `innship.toml` | Refuse a different name |
| `version` | A SemVer version, such as `1.3.0-beta.2` | [Compare versions](#ordering-versions) |
| `build` | A random build id, only on a [private build](private.md) | |
| `channel` | The channel this pointer belongs to | Refuse a pointer for a channel they don't follow, so it can't be replayed onto another |
| `files` | Each file's name, lowercase hex SHA-256 and size in bytes | Check the download against them |
| `requires` | The oldest version of each thing the release runs on | Don't run it if they lack one or have an older version |
| `meta` | Anything else the publisher wants signed. innship never reads it | |
| `revoked` | Every revoked version on every channel | [Move off them](#when-a-client-updates) |
| `revoked_below` | Every version below this one is revoked too | The same |
| `issued` | A Unix time, on pointers and the index | With a state directory, refuse one issued before the newest they've trusted |
| `expires` | A Unix time, on pointers and the index when `lifetime` is set | Refuse an expired one |

- File names are made of letters, digits, `.`, `-`, `_` and `+`.
- Names in `requires` are lowercase letters, digits, `-` and `_`.
- A file can have `chunks`, the SHA-256 and size of its chunk list, instead of being stored under `<version>/`. See [Chunked files](#chunked-files).
- In a private build, each file also has an `encrypted` object that says where its ciphertext is stored and how it was encrypted.

### Ordering versions

- A release sorts above its pre-releases.
- Pre-releases whose last dot-separated part is a number sort by that number, so `beta.10` is newer than `beta.9`.
- Build metadata is ignored.

## Chunked files

A chunked file is stored as chunks cut by content-defined chunking. Each chunk is at `chunks/<sha256>`, named by the SHA-256 of its bytes, and is shared by every release that has it. The chunk list is stored the same way, under its own SHA-256:

```
innship-chunks 1\n
then, for each chunk in order: its 32-byte SHA-256, then its size as a 4-byte little-endian number
```

The manifest signs the chunk list's hash, and the list's sizes add up to the file's `size`. A client checks the list, each chunk and the whole file against their hashes. It doesn't download chunks it already has in other files, because the same bytes always split into the same chunks.

Chunks are cut with a gear hash over the bytes. A chunk is between 128 KiB and 2 MiB long, and about 512 KiB on average. The gear table, masks and bounds are part of the format and are fixed in `innship-core`'s `chunks` module.

## Index

`index.json` has the same `schema`, `name`, `revoked`, `revoked_below`, `issued` and `expires` as a pointer, and two more fields:

| Field | What it holds |
| --- | --- |
| `channels` | The public release that each channel is on |
| `releases` | Every public release, newest first, as its manifest plus `channels`, the channels that have ever pointed at it |

Private builds are never listed.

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

| Field | What it holds |
| --- | --- |
| `releases` | Every release manifest the new key may re-sign, by its storage key and SHA-256. `innship resign` re-signs exactly these, revokes any other public version, and rebuilds the channel pointers and the index |
| `backup` | A new backup public key, which signs every rotation after this one. `innship backup rotate` writes a rotation with it that keeps the signing key and has no `releases`. `innship resign` ignores that one |

| Signature | Made with | Over |
| --- | --- | --- |
| `.sig`, always | The backup key | The project's context followed by `key-rotation\n`, so no release signature can pass as one |
| `.cosig`, sometimes | The signing key | The context followed by `key-rotation-cosign\n` |

The signatures are written first and then the rotation, and none of them ever change.

### How a client follows rotations

A client that knows the backup key does this before it trusts anything signed. Starting after the newest epoch it trusts, it fetches `keys/<epoch>.json` for each epoch in turn until one is missing. Then it goes through them in order:

- A rotation the trusted backup key signed and the trusted signing key co-signed takes effect at once, and replaces any rotation still waiting.
- A rotation only the trusted backup key signed waits. While it does, the client trusts no signing key at all. A later one only the backup key signed replaces it and starts the wait again.
- A waiting rotation takes effect once it has waited, by default three days from when the client first saw it, before the rotations after it are checked against the keys it names.
- Any other file is skipped, so writing junk at an epoch can't block a later rotation.

Taking effect means moving to the rotation's key, and to its new backup key if it has one.

- With a state directory, the client remembers the newest keys and epoch it reached, and when it first saw each waiting rotation.
- An app can pin a newer key and its epoch with `key_epoch`. The client never follows a rotation at or below that epoch.

## Signatures

Each `manifest.json` has a detached signature beside it in `manifest.json.sig`. The signature is a raw 3309-byte ML-DSA-65 signature (FIPS 204, pure mode, empty FIPS 204 context) over the project's context string followed by the exact bytes of the file:

```
signature = ML-DSA-65.Sign(secret key, context || manifest bytes)
```

| Part | Format |
| --- | --- |
| Context | A short string from `innship.toml`, such as `example-app/v1\n`. It ties signatures to one project, even when projects share a key |
| Secret key | The 32-byte ML-DSA key generation seed, as base64url without padding |
| Public key | The 1952-byte encoded verifying key, as standard base64 |

innship signs with the deterministic variant, and clients verify either variant.

## Channels

A channel is a name such as `stable` or `beta` with a pointer to one release.

| Command | What it does to channels |
| --- | --- |
| `innship publish` | Points the release's channel at it |
| `innship promote` | Points another channel at an existing release |
| `innship revoke` | Adds the version to every pointer's revoked list, and moves each channel that was on it to the newest earlier release that isn't revoked |
| `innship revoke --below` | Raises `revoked_below`, and moves each channel on a revoked version to the newest release it has carried that isn't |
| `innship delete` | Revokes the version, then removes it from the index and storage. Publishing it again takes it off every pointer's revoked list |

The `stable` channel never falls back to a pre-release.

A channel that includes others in `innship.toml` moves along when one of them moves to a newer release than it's on.

## When a client updates

A client following a channel moves to the pointer's release when all of these hold:

- the pointer is signed with the pinned public key and context, is for this app and this channel, and is fresh;
- the release isn't revoked, has a file for this platform, and its requirements are met;
- the release is newer than the running version, or the running version is revoked;
- on `stable`, the release isn't a pre-release unless the running version is one too.

When the pointer's release fails only the requirements, the client looks in the index instead.

Moving off a revoked version is the only time a client goes to a lower version.
