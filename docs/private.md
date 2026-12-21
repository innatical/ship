# Private releases

A private build is a release that only some users can install. Its files are encrypted and served from the same public storage and CDN as every other release, and the app's own backend decides who gets the key. The backend never serves the files themselves.

## Threat model

Anyone can download a private build's files, but they're ciphertext. The 32-byte key that opens a build comes only from your backend, which checks whatever it wants first, such as the user's sign-in, plan or tester list. The release signature works exactly as it does for public releases, so a client still installs only builds you signed, and the key only adds confidentiality.

There are limits. Someone who was given a build's key can keep it and share it, so treat a build as public to everyone you ever gave its key to. The sizes and upload times of private files are visible to anyone who can see the storage. A channel pointer and a build's manifest are signed but not encrypted, so anyone who knows their URLs can read the version and the file names: give private channels unguessable names such as `testers-q7x2`, and don't let the bucket list its contents publicly. Whoever holds `INNSHIP_CONTENT_SECRET` can derive the key of every private build, past and future, so keep it as carefully as the signing key.

## Publishing

```sh
innship keygen --content --out innship-content.key
INNSHIP_CONTENT_SECRET=$(cat innship-content.key) innship publish --version 2.0.0-rc.1 --channel testers-q7x2 --private dist/*
```

`--private` makes the release a private build, and so does publishing to a channel marked private in `innship.toml`:

```toml
[channels.testers-q7x2]
private = true
```

Each private build gets a random build id, 16 random bytes in base64url without padding, such as `AAECAwQFBgcICQoLDA0ODw`. Its files and manifest are stored as:

```
<prefix>/private/<build>/<file id>              an encrypted file
<prefix>/private/<build>/manifest.json          the build's signed manifest
<prefix>/private/<build>/manifest.json.sig
```

File ids are random in the same way, so the storage layout shows neither versions nor file names. Private builds can't be attached to a GitHub release, since that would publish them unencrypted.

`promote`, `revoke` and `status` work on private builds too. `innship promote` takes a version or a build id. Revoking a version revokes its public release and its private builds. A channel on a public release only falls back to public releases, while a private channel can fall back to either. `innship publish` and `innship promote` refuse to put a private build on `stable` without `--force`, since most of its clients won't have a key.

To release a private build to everyone, publish the same version again without `--private`. Its public release then takes precedence wherever the version is named, while the private build stays where it is.

`innship content-key <build id or version>` prints a build's key in base64url, which is handy for checking a backend.

## The manifest

A private build's manifest has a `build` field, and each file carries how it's stored:

```json
{
  "schema": 1,
  "name": "example-app",
  "version": "2.0.0-rc.1",
  "build": "AAECAwQFBgcICQoLDA0ODw",
  "channel": "testers-q7x2",
  "files": {
    "example-app-linux-x86_64.AppImage": {
      "sha256": "<plaintext SHA-256>",
      "size": 200000,
      "encrypted": {
        "scheme": "innship-stream-v1",
        "nonce": "<19 bytes in base64url>",
        "path": "private/AAECAwQFBgcICQoLDA0ODw/EBESExQVFhcYGRobHB0eHw",
        "sha256": "<ciphertext SHA-256>",
        "size": 200064
      }
    }
  },
  "revoked": []
}
```

The top-level `sha256` and `size` describe the plaintext, and those under `encrypted` describe the stored ciphertext. `path` is relative to the storage prefix and always lies inside `private/<build>/`. A manifest with a `build` must have every file encrypted, and one without must have none.

## Key derivation

Every build's key is derived from the content secret, so nothing has to be registered per build:

```
key = HKDF-SHA256(
    IKM  = content secret (32 bytes)
    salt = none (HKDF's default of 32 zero bytes)
    info = "innship/content/v1\n" || name || "\n" || build id
    L    = 32
)
```

`name` is the project's name from `innship.toml` and the build id is its base64url text, both as UTF-8. The content secret is written as base64url without padding.

Test vector: with the secret `000102…1e1f` (the bytes 0 to 31), the name `example-app` and the build id `AAECAwQFBgcICQoLDA0ODw`, the key is `989e9d6ce0cde06874eb61cf4b20e75e17d3acf078eaf3612d2297d5b37d0056`.

In Rust, `innship_core::content::content_key(&secret, name, build)` does this, and `innship_update` re-exports it.

## Encryption: innship-stream-v1

Each file is encrypted on its own with XChaCha20-Poly1305 and the build's key, in chunks:

- The plaintext is split into 65536-byte chunks. The last chunk holds the remainder and may be shorter, or full when the size is a multiple of 65536. An empty file is one empty chunk.
- Each chunk is sealed with no associated data, and its 16-byte tag follows its ciphertext. The file is the sealed chunks one after another, so it's the plaintext size plus 16 bytes per chunk.
- Chunk `i`, counting from 0, uses the 24-byte nonce `prefix || i || last`. `prefix` is the file's 19 random bytes from the manifest's `nonce`, `i` is a 32-bit big-endian counter, and `last` is one byte, `0x01` for the final chunk and `0x00` for the others.

A reader takes 65552-byte sealed chunks while more data follows them, and opens whatever remains at the end, which must be 16 to 65552 bytes, as the last chunk. Because the counter and the last flag are in the nonce, a reordered, dropped, truncated or extended file fails to authenticate.

Test vector: with the key above and the prefix `a0a1a2…b2` (the bytes 0xa0 to 0xb2), the five-byte plaintext `0001020304` encrypts to `39bbdd650799f8f6d6539821d7a70f20c40f7e8bfa`. More vectors, made with an independent implementation, are in `testdata/private/vectors.json`.

## What the client does

`check()` reads the signed channel pointer as usual and needs no key. `prepare()` calls the key provider with the app's name, the channel, the version and the build id, then downloads the file, decrypting it as it streams to disk. It checks the ciphertext's size and SHA-256 against the manifest, opens the last chunk, and checks the plaintext's size and SHA-256 before staging the update. Any failure removes the partial file and returns an error.

## The backend's part

The backend needs the content secret and the project name, and its own rules about who may have which build. It receives the key provider's request, typically the build id and the version along with the user's credentials, decides whether that user may have the build, and if so returns the 32-byte key from the derivation above. How the request and the key travel is up to the app; base64url is a convenient encoding for the key. The backend never needs to see the build's files.

In Rust:

```rust
let secret = innship_core::content::decode_key(&std::env::var("INNSHIP_CONTENT_SECRET")?).ok_or("bad secret")?;
if user_may_have(&user, build_id) {
    let key = innship_core::content::content_key(&secret, "example-app", build_id);
    respond(innship_core::content::encode_key(&key));
}
```

In another language it's one HKDF call with the inputs above.
