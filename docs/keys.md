# Key management

A project has two keys. The signing key signs every release, and lives wherever CI reads its secrets. The backup key signs key rotations, and lives with you, somewhere CI can't reach. Neither one alone can take over a project's updates: a leaked signing key can be retired with the backup key, and a leaked backup key can only pause updates until you replace it.

innship puts each key where it belongs and does the work of a rotation for you. This page explains the commands, how to set up each place a key can go, and what happens when something leaks.

## Setting up

```sh
innship init
```

`init` asks for anything `innship.toml` doesn't already say, then:

1. makes the backup key, stores it, and shows it as a sheet to write down;
2. makes the signing key and stores it for CI, without writing it to disk;
3. makes storage credentials for CI, when `storage_credentials` is set;
4. protects `keys/` in storage, when `lock` is set;
5. writes `innship.toml` with both public keys, and on GitHub, a workflow that runs `innship resign` and `innship cosign` when asked, and one that runs `innship watch` every hour.

Every question has a flag, so `init` also runs without a terminal: `innship init --name example-app --secrets github --trigger github --storage-credentials r2 --lock r2 --backup 1password --yes`. Settings a provider needs, such as the 1Password vault, can be written in `innship.toml` beforehand.

If a project already names keys that nothing has been published with yet, `innship init --replace` makes new ones. It refuses once storage holds a release or a rotation.

## Several projects

When one `innship.toml` holds several `[projects]`, as the README describes, they share one signing key and one backup key, and every key command acts on all of them at once. `init` makes one pair of keys, `rotate` and `breach` write a rotation into each project's storage, and CI co-signs and re-signs them all in one job each. `watch`, `status`, `resign` and `cosign` go through each project in turn, and `key` prints the keys they share. Key commands refuse `--project` when they would change keys, so one project can't drift from the rest. The projects must use the same bucket.

## How rotations are signed

Every rotation is signed with the backup key. What else signs it decides when clients follow it:

| Signed with | Used by | Clients |
| --- | --- | --- |
| The backup key and the current signing key | `innship rotate`, `innship backup rotate` | Follow it at once. |
| Only the backup key | `innship breach`, and `--backup-only` | Stop trusting the old signing key at once, and trust the new keys once the rotation has waited, three days unless `wait` says otherwise. Until then they get no updates. |

You never hold the signing key, so innship drafts the rotation under `drafts/` in storage, signed with the backup key, and starts `innship cosign` in CI to add the signing key's signature. CI only co-signs a draft the current backup key signed, for the next epoch.

A rotation signed with only the backup key can be replaced while it waits by one signed with both keys, as long as that one is signed with the keys from before it. That's what makes a leaked backup key recoverable: whoever has it can only write a rotation signed with the backup key, which pauses updates for the wait, and you replace it, and the leaked backup key with it, by running `innship backup rotate`. Clients go with the replacement as long as they see it before the wait is over.

As far as innship can tell, whoever can start CI jobs that read its secrets holds the signing key. Protect that the way you would the key itself, such as with a deployment environment that needs approval.

## When the signing key leaks

```sh
innship breach --since 2026-12-20T14:30Z
```

Give `--since` the earliest time the key could have leaked. `breach` shows what it's going to do and asks first. Then it:

1. makes a new signing key and stores it for CI;
2. writes a rotation to the new key, signed with only the backup key since the old signing key can't be trusted, listing every release uploaded before `--since`;
3. makes new storage credentials for CI and revokes every other set innship made;
4. makes sure `keys/` is protected in storage;
5. starts `innship resign` in CI and waits for it.

Clients that know the backup key stop trusting the old key as soon as the rotation is written, and trust the new one once the rotation has waited. `resign` re-signs the releases the rotation kept with the new key right away, revokes the rest, and moves channels back off them, so updates flow again as soon as the wait is over. The upload times come from storage itself, so whoever had the old key can't make a release look older than it is.

At the end, `breach` lists what it couldn't do for you, such as replacing other secrets CI held. Commit `innship.toml` afterwards, since it now expects the new key epoch.

`innship rotate` moves to a new signing key on a schedule. CI co-signs it with the current key, so clients follow it at once. It keeps every release and the storage credentials unless you pass `--revoke-since` or `--credentials`. With `--to` it moves to a key you made elsewhere, and leaves storing it to you. If the signing key is lost rather than leaked, `--backup-only` rotates without it, with the wait.

## Looking after the backup key

| Command | What it does |
| --- | --- |
| `innship backup check` | Checks the backup key is where `innship.toml` says, and is the current one. |
| `innship backup sheet` | Shows the backup key as a sheet to write down. |
| `innship backup restore` | Stores the backup key from its sheet, or from `INNSHIP_BACKUP_KEY` with `--from-env`. |
| `innship backup rotate` | Moves the project to a new backup key, signed with the old one and co-signed by CI. |

Keep the written sheet somewhere safe and away from your computer. It's how you get back in if the place the backup key is stored is lost. The last four characters are a checksum, so a mistyped sheet is caught rather than restoring the wrong key.

If the backup key is lost and you have no sheet, the signing key still works. Make a new backup key with `innship keygen`, set it as `backup_key`, and release a build that pins it. Clients pick it up as they update.

If the backup key leaks, run `innship backup rotate`. CI co-signs a rotation to a new backup key, and the leaked one can't sign anything after it. If whoever has it already wrote a rotation, clients have stopped updating, and your rotation replaces theirs as long as it's written before their wait is over. `innship watch` exists to tell you in time.

If both keys leak, nothing in storage can help. Release a build that pins new keys, and ask users to reinstall if they can't update.

## Watching

```sh
innship watch
```

`watch` fails when storage holds a rotation `innship.toml` doesn't expect, including one waiting to take effect, when a file under `keys/` wasn't signed with the backup key, when the release list isn't signed with the current key, or when `keys/` isn't protected. It reads over the public `url` when there is one, so it needs no credentials. `init` adds a GitHub workflow that runs it every hour, and a failed run is how you hear about it.

## Pinning keys in builds

Apps pin the current keys, so a build can't be talked into trusting a retired key, even without a state directory:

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

While a rotation is waiting, `key` prints the keys from before it, so a build never pins keys that haven't taken effect.

The updater counts the wait from when it first saw the rotation, and remembers that in its state directory. Without one, the count starts again each time the app starts.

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

`manual` tells you exactly what to do and waits, so every setup works, just with more typing. Without a `trigger`, innship tells you to run `innship resign` or `innship cosign` in CI, and waits for the co-signature itself. Without a `lock`, nothing protects `keys/`. `command` runs your own commands for anything innship has no provider for. `wait` is how long a rotation signed with only the backup key waits, and apps should pass the same to `rotation_wait`. It applies to every rotation, including ones already waiting, so set it once. `epoch` is the rotation innship last wrote, which `watch` checks against.

### GitHub

```toml
[keys.github]
repo = "owner/repo"          # defaults to the repository gh finds here
environment = "release"      # keeps the secrets in a deployment environment
workflow = "innship-keys.yml"
ref = "main"
```

innship uses the `gh` CLI, signed in as someone who can set the repository's secrets and run its workflows. Secrets go to `gh` on stdin. The workflow takes a `task` input, `resign` or `cosign`. Keeping the secrets in a deployment environment lets you require approval before a job can read them.

### GitLab

```toml
[keys.gitlab]
project = "group/project"
environment = "production"   # the variables' environment scope
ref = "main"
```

innship uses `glab api`. Variables are masked. For `trigger = "gitlab"`, `init` prints a job to add to `.gitlab-ci.yml`, which runs `innship $INNSHIP_TASK` when the pipeline's `INNSHIP_TASK` variable is `resign` or `cosign`.

### 1Password

```toml
[keys.1password]
vault = "CI"                 # the vault CI's service account reads
item = "example-app CI"      # the default
backup_vault = "Private"     # the default; CI must never be able to read it
backup_item = "example-app backup key"
account = "my.1password.com"
```

With `secrets = "1password"`, CI's secrets are fields of one item, and CI reads them with a service account, such as with `1password/load-secrets-action` on GitHub, or `op read op://CI/example-app CI/INNSHIP_SIGNING_KEY` elsewhere. Rotating then never touches the CI system itself, so it works with any CI that can run `op`.

With `backup = "1password"`, the backup key is unlocked with Touch ID or your password through the 1Password app, and syncs to your other devices.

The two vaults must be different, and the service account must only have access to the CI vault, or a leaked CI token could read the backup key. innship refuses to use the same vault for both. Keep in mind that someone who took over your own 1Password account could reach both, so keep the written sheet too.

### Cloudflare R2

```toml
[keys.r2]
account_id = "..."
jurisdiction = "eu"          # only for buckets outside the default jurisdiction
```

innship reads a Cloudflare API token from `CLOUDFLARE_API_TOKEN`, or uses your `wrangler login` when that isn't set. The token needs permission to edit account API tokens, to make and revoke CI's credentials, and to edit R2 storage, to set the bucket lock. wrangler's login can set the lock but can't make API tokens, so `init`, `rotate` and `breach` need `CLOUDFLARE_API_TOKEN` when `storage_credentials = "r2"`. CI's credentials are account API tokens that can only read and write this bucket, named `innship <name> epoch <n>`. The lock is a bucket lock rule that keeps everything under `keys/` forever.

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

Every command runs in a shell with `INNSHIP_NAME` set to the `name` in the config. `set_secret` gets the value on stdin and the name in `{name}` and `INNSHIP_SECRET_NAME`. `trigger` runs with the terminal attached and `INNSHIP_TASK` set to `resign` or `cosign`, and should exit once that command has finished in CI, failing if it failed. `issue_credentials` prints `{"access_key_id": "...", "secret_access_key": "..."}`, with the label in `INNSHIP_CREDENTIALS_LABEL`. `revoke_credentials` revokes every credential except `INNSHIP_KEEP_ACCESS_KEY_ID` and prints what it revoked, one per line.

### Keeping the backup key

`keychain` keeps the backup key in the macOS Keychain, the Windows Credential Manager, or the Secret Service on Linux, which GNOME Keyring and KWallet provide. A Linux server usually has no Secret Service, so use `file` or `1password` there.

`file` keeps it in a file encrypted with a passphrase using Argon2id and XChaCha20-Poly1305, at `~/.innship/<name>.backup` unless `[keys.file]` gives a `path`. innship asks for the passphrase, or reads `INNSHIP_BACKUP_PASSPHRASE`.

`env` leaves it to you: innship shows the key once at `init`, and reads it from `INNSHIP_BACKUP_KEY` whenever it needs it.
