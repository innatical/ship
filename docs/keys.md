# Key management

A project has two keys, and neither one alone can take over its updates.

| Key | What it signs | Where it lives | If it leaks |
| --- | --- | --- | --- |
| Signing key | Every release | Wherever CI reads its secrets | [Retire it](#when-the-signing-key-leaks) with the backup key |
| Backup key | Key rotations | With you, where CI can't reach it | It can only pause updates until you [replace it](#when-the-backup-key-leaks) |

## Setting up

```sh
innship init
```

`init` asks for anything `innship.toml` doesn't already say, then:

1. makes the backup key, stores it, and shows it as a sheet to write down;
2. makes the signing key and stores it for CI, without writing it to disk;
3. makes storage credentials for CI, when `storage_credentials` is set;
4. protects `keys/` in storage, when `lock` is set;
5. writes `innship.toml` with both public keys;
6. on GitHub, adds a workflow that runs `innship resign` and `innship cosign` when asked, and one that runs `innship watch` every hour.

Every question has a flag, so `init` also runs without a terminal:

```sh
innship init --name example-app --secrets github --trigger github --storage-credentials r2 --lock r2 --backup 1password --yes
```

Write settings a provider needs, such as the 1Password vault, in `innship.toml` beforehand.

If a project already has keys but nothing has been published with them, `innship init --replace` makes new ones. It refuses once storage holds a release or a rotation.

## Several projects

[Projects in one `innship.toml`](../README.md#several-projects-in-one-file) share one signing key and one backup key, and have to use the same bucket.

- `init`, `rotate` and `breach` act on all of them at once, and CI co-signs and re-signs them in one job each.
- `watch`, `status`, `resign` and `cosign` go through each project in turn.
- Commands that change keys refuse `--project`, so one project can't drift from the rest.

## How rotations are signed

Every rotation is signed with the backup key. What else signs it decides when clients follow it:

| Signed with | Used by | Clients |
| --- | --- | --- |
| The backup key and the current signing key | `innship rotate`, `innship backup rotate` | Follow it at once. |
| Only the backup key | `innship breach`, and `--backup-only` | Stop trusting the old signing key at once, and trust the new keys once the rotation has waited, three days unless `wait` says otherwise. Until then they get no updates. |

You never hold the signing key, so CI adds its signature:

1. innship drafts the rotation under `drafts/` in storage, signed with the backup key.
2. It starts `innship cosign` in CI, which co-signs it. CI only accepts a draft for the next epoch, signed by the current backup key.

**Whoever can start CI jobs that read its secrets effectively holds the signing key.** Protect that the way you would the key itself, such as with a deployment environment that needs approval.

### Why a leaked backup key is recoverable

Someone with only the backup key can only write a rotation that waits. While it does, updates are paused, and a rotation signed with both of the earlier keys can replace it. `innship backup rotate` writes that one and replaces the leaked key with it. Clients go with the replacement as long as they see it before the wait is over.

## When the signing key leaks

```sh
innship breach --since 2026-12-20T14:30Z
```

Give `--since` the earliest time the key could have leaked. `breach` shows what it's going to do and asks first. Then it:

1. makes a new signing key and stores it for CI;
2. writes a rotation to the new key, signed with only the backup key, listing every release uploaded before `--since`;
3. makes new storage credentials for CI and revokes every other set innship made;
4. makes sure `keys/` is protected in storage;
5. starts `innship resign` in CI and waits for it.

`resign` re-signs the releases the rotation kept, revokes the rest, and moves channels back off them. The upload times come from storage itself, so whoever had the old key can't make a release look older than it is.

Clients that know the backup key stop trusting the old key as soon as the rotation is written. Updates flow again once the wait is over.

**Afterwards,** commit `innship.toml`, since it now expects the new key epoch. Then do what `breach` lists at the end, such as replacing other secrets CI held.

### Changing the signing key on a schedule

`innship rotate` moves to a new signing key. CI co-signs it with the current one, so clients follow it at once. It keeps every release and the storage credentials.

| Option | What it does |
| --- | --- |
| `--revoke-since` | Also revokes releases uploaded since then |
| `--credentials` | Also replaces the storage credentials |
| `--to` | Moves to a key you made elsewhere, and leaves storing it to you |
| `--backup-only` | Rotates without the signing key, with the wait. Use it if the key is lost rather than leaked |

## Looking after the backup key

| Command | What it does |
| --- | --- |
| `innship backup check` | Checks the backup key is where `innship.toml` says, and is the current one. |
| `innship backup sheet` | Shows the backup key as a sheet to write down. |
| `innship backup restore` | Stores the backup key from its sheet, or from `INNSHIP_BACKUP_KEY` with `--from-env`. |
| `innship backup rotate` | Moves the project to a new backup key, signed with the old one and co-signed by CI. |

**Keep the written sheet somewhere safe and away from your computer.** It's how you get back in if the place the backup key is stored is lost. The last four characters are a checksum, so a mistyped sheet is caught.

### When the backup key is lost

If you have no sheet either, the signing key still works:

1. Make a new backup key with `innship keygen`, and set it as `backup_key`.
2. Release a build that pins it. Clients pick it up as they update.

### When the backup key leaks

Run `innship backup rotate`. The leaked key can't sign anything after it.

If whoever has it already wrote a rotation, clients have stopped updating. Yours replaces theirs **as long as it's written before their wait is over**, and [`innship watch`](#watching) exists to tell you in time.

### When both leak

Nothing in storage can help. Release a build that pins new keys, and ask users to reinstall if they can't update.

## Watching

```sh
innship watch
```

`watch` fails when:

- storage holds a rotation `innship.toml` doesn't expect, including one waiting to take effect,
- a file under `keys/` wasn't signed with the backup key,
- the release list isn't signed with the current key,
- `keys/` isn't protected.

It reads over the public `url` when there is one, so it needs no credentials. On GitHub, `init` adds a workflow that runs it every hour, and a failed run is how you hear about it.

## Pinning keys in builds

Apps pin the current keys, so a build can't be talked into trusting a retired one:

```sh
innship key --env >> "$GITHUB_ENV"
```

```rust
let updater = Updater::new("example-app", URL, env!("INNSHIP_PUBLIC_KEY"), "example-app/v1\n")?
    .backup_key(env!("INNSHIP_BACKUP_PUBLIC_KEY"))?
    .key_epoch(env!("INNSHIP_KEY_EPOCH").parse().unwrap())
    .rotation_wait(Duration::from_secs(env!("INNSHIP_ROTATION_WAIT").parse().unwrap()))
    .state_dir(data_dir.join("updates"));
```

- While a rotation is waiting, `key` prints the keys from before it, so a build never pins keys that haven't taken effect.
- The updater counts the wait from when it first saw the rotation. **Without a state directory, the count starts again each time the app starts.**

## Where keys go

Each job has a few providers, chosen under `[keys]` in `innship.toml`:

```toml
[keys]
secrets = "github"
trigger = "github"
storage_credentials = "r2"
lock = "r2"
backup = "1password"
wait = "3d"
epoch = 0
```

| Setting | What it decides | Providers |
| --- | --- | --- |
| `secrets` | Where CI reads `INNSHIP_SIGNING_KEY`, `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` | `github`, `gitlab`, `1password`, `command`, `manual` |
| `trigger` | How CI is asked to run `innship resign` and `innship cosign` | `github`, `gitlab`, `command`, `manual`, `none` |
| `storage_credentials` | How CI's storage credentials are replaced | `r2`, `aws`, `command`, `manual`, `none` |
| `lock` | How `keys/` is protected in storage | `r2`, `aws`, `manual`, `none` |
| `backup` | Where the backup key is kept | `1password`, `keychain`, `file`, `env` |
| `wait` | How long a rotation signed with only the backup key waits. It applies to ones already waiting too, so set it once. Apps should pass the same to `rotation_wait` | |
| `epoch` | The rotation innship last wrote, which `watch` checks against | |

- `manual` tells you exactly what to do and waits, so every setup works.
- `command` runs [your own commands](#your-own-commands).
- `trigger = "none"` makes innship tell you to run `innship resign` or `innship cosign` in CI. It waits for the co-signature itself.
- `lock = "none"` leaves `keys/` unprotected.

### GitHub

```toml
[keys.github]
repo = "owner/repo"          # defaults to the repository gh finds here
environment = "release"      # keeps the secrets in a deployment environment
workflow = "innship-keys.yml"
ref = "main"
```

innship uses the `gh` CLI, signed in as someone who can set the repository's secrets and run its workflows. Secrets go to `gh` on stdin. The workflow takes a `task` input, `resign` or `cosign`.

With a deployment environment, you can require approval before a job can read the secrets.

### GitLab

```toml
[keys.gitlab]
project = "group/project"
environment = "production"   # the variables' environment scope
ref = "main"
```

innship uses `glab api`, and variables are masked.

For `trigger = "gitlab"`, `init` prints a job to add to `.gitlab-ci.yml`. It runs `innship $INNSHIP_TASK` when the pipeline's `INNSHIP_TASK` variable is `resign` or `cosign`.

### 1Password

```toml
[keys.1password]
vault = "CI"                 # the vault CI's service account reads
item = "example-app CI"      # the default
backup_vault = "Private"     # the default; CI must never be able to read it
backup_item = "example-app backup key"
account = "my.1password.com"
```

**With `secrets = "1password"`,** CI's secrets are fields of one item, which CI reads with a service account. On GitHub that can be `1password/load-secrets-action`, and elsewhere `op read op://CI/example-app CI/INNSHIP_SIGNING_KEY`. Rotating never touches the CI system, so it works with any CI that can run `op`.

**With `backup = "1password"`,** you unlock the backup key with Touch ID or your password through the 1Password app, and it syncs to your other devices.

**The service account must only have access to the CI vault**, or a leaked CI token could read the backup key. innship refuses to use the same vault for both. Someone who took over your own 1Password account could still reach both, so keep the written sheet too.

### Cloudflare R2

```toml
[keys.r2]
account_id = "..."
jurisdiction = "eu"          # only for buckets outside the default jurisdiction
```

innship uses `CLOUDFLARE_API_TOKEN`, or your `wrangler login` when that isn't set.

| To | You need |
| --- | --- |
| Make and revoke CI's credentials, with `storage_credentials = "r2"` | `CLOUDFLARE_API_TOKEN` that can edit account API tokens. wrangler's login can't |
| Set the bucket lock, with `lock = "r2"` | Permission to edit R2 storage. wrangler's login works |

CI's credentials are account API tokens that can only read and write this bucket, named `innship <name> epoch <n>`. The lock is a bucket lock rule that keeps everything under `keys/` forever.

### AWS

```toml
[keys.aws]
user = "example-app-ci"      # the IAM user CI signs in as
profile = "admin"
```

innship uses the `aws` CLI. It replaces the user's access keys, and adds an inline policy named `innship-protect-keys-<name>` that denies the user any write under `keys/`.

### Your own commands

```toml
[keys.command]
set_secret = "vault kv put secret/ci/{name} value=-"
trigger = "./scripts/run-in-ci.sh innship \"$INNSHIP_TASK\""
issue_credentials = "./scripts/new-storage-key.sh"
revoke_credentials = "./scripts/revoke-storage-keys.sh"
```

Every command runs in a shell with `INNSHIP_NAME` set to the `name` in the config.

| Command | What it gets | What it does |
| --- | --- | --- |
| `set_secret` | The value on stdin, and the name in `{name}` and `INNSHIP_SECRET_NAME` | Stores the secret |
| `trigger` | `INNSHIP_TASK`, set to `resign` or `cosign`, and the terminal | Exits once that command has finished in CI, and fails if it failed |
| `issue_credentials` | A label in `INNSHIP_CREDENTIALS_LABEL` | Prints `{"access_key_id": "...", "secret_access_key": "..."}` |
| `revoke_credentials` | `INNSHIP_KEEP_ACCESS_KEY_ID` | Revokes every credential except that one, and prints what it revoked, one per line |

### Keeping the backup key

| `backup` | Where it is |
| --- | --- |
| `1password` | In [1Password](#1password) |
| `keychain` | The macOS Keychain, the Windows Credential Manager, or the Secret Service on Linux, which GNOME Keyring and KWallet provide. A Linux server usually has none |
| `file` | A file encrypted with a passphrase using Argon2id and XChaCha20-Poly1305, at `~/.innship/<name>.backup` unless `[keys.file]` gives a `path`. innship asks for the passphrase, or reads `INNSHIP_BACKUP_PASSPHRASE` |
| `env` | Wherever you put it. innship shows the key once at `init`, and reads it from `INNSHIP_BACKUP_KEY` |
