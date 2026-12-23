//! The key management commands: setting a project or several sharing keys up, rotating its signing key after a breach or on
//! schedule, looking after the backup key, watching for rotations nobody asked for, and telling builds which keys to
//! pin.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use innship_core::{INDEX, KeyRotation, PublicKey, SCHEMA, SIG, SecretKey, Trusted, rotation_key, sha256_hex};
use toml_edit::{DocumentMut, Item, value};

use crate::{
    Cli, Project,
    config::{self, Config},
    keys::{self, BackupHolder, Keys, Task, Trigger, prompt, sheet},
    release::{self, Rotations},
    storage,
    ui::{self, eprintln},
};

/// The projects a key command acts on, and the innship.toml that says where their keys go. A file with `[projects]`
/// holds several projects that share one signing key and one backup key.
pub struct Scope {
    pub config: Config,
    pub members: Vec<Config>,
    /// Whether `--project` picked one project out of several, which may only be looked at, not have its keys changed.
    partial: bool,
}

impl Scope {
    pub fn load(cli: &Cli, config: Config) -> Result<Self> {
        if let Some(id) = &cli.project {
            let member = config.clone().select(Some(id))?;
            return Ok(Self {
                partial: config.projects.len() > 1,
                members: vec![member],
                config,
            });
        }
        if config.projects.len() > 1 && cli.storage.is_some() {
            bail!("--storage can only be used with one project; pick it with --project");
        }
        Ok(Self {
            members: config.every_project()?,
            config,
            partial: false,
        })
    }

    pub fn is_group(&self) -> bool {
        self.config.projects.len() > 1
    }

    /// Refuses to change the keys of one project that shares them, which would leave the others behind.
    fn owns_keys(&self) -> Result<()> {
        if self.partial {
            bail!("the projects in innship.toml share their keys, so change them without --project");
        }
        Ok(())
    }

    /// What the providers that serve every project see: the file's name and the bucket its projects share.
    fn provider(&self) -> Result<keys::Project> {
        if self.config.projects.is_empty() {
            return keys::Project::from_config(&self.config);
        }
        let mut bucket = None;
        for member in &self.members {
            let project = keys::Project::from_config(member)?;
            if bucket.is_some() && project.bucket != bucket {
                bail!("the projects in innship.toml are in different buckets");
            }
            bucket = project.bucket;
        }
        let name = self
            .config
            .name()
            .context("set name at the top of innship.toml, for the keys its projects share")?;
        Ok(keys::Project {
            name: name.to_owned(),
            bucket,
            prefix: String::new(),
            dir: self.config.dir.clone(),
        })
    }

    fn open(&self, cli: &Cli) -> Result<Vec<Project>> {
        self.members.iter().map(|member| Project::open(cli, member.clone())).collect()
    }

    /// Starts a message about one project, naming it when there are several.
    fn label(&self, member: &Config) -> String {
        match self.is_group() {
            true => ui::label(member.name.as_deref().unwrap_or_default()),
            false => String::new(),
        }
    }
}

#[derive(Args)]
pub struct InitArgs {
    /// The project's name, as apps give it to the updater.
    #[arg(long)]
    name: Option<String>,
    /// Where storage is served publicly, such as https://downloads.example.com/app.
    #[arg(long)]
    url: Option<String>,
    /// Where CI reads its secrets: github, gitlab, 1password, command or manual.
    #[arg(long)]
    secrets: Option<String>,
    /// How CI is asked to run innship resign and innship cosign: github, gitlab, command, manual or none.
    #[arg(long)]
    trigger: Option<String>,
    /// How storage credentials are replaced: r2, aws, command, manual or none.
    #[arg(long)]
    storage_credentials: Option<String>,
    /// How keys/ is protected in storage: r2, aws, manual or none.
    #[arg(long)]
    lock: Option<String>,
    /// Where the backup key is kept: 1password, keychain, file or env.
    #[arg(long)]
    backup: Option<String>,
    /// Makes new keys even though innship.toml has some, as long as nothing has been published with them.
    #[arg(long)]
    replace: bool,
    /// Answers yes to every question.
    #[arg(long)]
    yes: bool,
}

#[derive(Args)]
pub struct RotateArgs {
    /// Moves to this public key, in base64 or as a path, instead of making a new key. innship then doesn't store the
    /// signing key for CI, since it doesn't have it.
    #[arg(long)]
    to: Option<String>,
    /// Drops every release uploaded at or after this time. Takes a UTC time like 2026-12-20 or 2026-12-20T14:30Z, or
    /// Unix seconds.
    #[arg(long, value_name = "TIME")]
    revoke_since: Option<String>,
    /// Also replaces CI's storage credentials.
    #[arg(long)]
    credentials: bool,
    /// Doesn't start innship resign in CI.
    #[arg(long)]
    no_resign: bool,
    /// Signs with only the backup key, for when CI's signing key is lost and can't co-sign. Clients stop trusting the
    /// old key at once, and trust the new one after the wait.
    #[arg(long)]
    backup_only: bool,
    /// Writes the rotation without asking first.
    #[arg(long)]
    yes: bool,
}

#[derive(Args)]
pub struct BreachArgs {
    /// When the signing key may have leaked. Every release uploaded since is dropped. Takes a UTC time like
    /// 2026-12-20 or 2026-12-20T14:30Z, or Unix seconds.
    #[arg(long, value_name = "TIME")]
    since: String,
    /// Doesn't start innship resign in CI.
    #[arg(long)]
    no_resign: bool,
    /// Goes ahead without asking first.
    #[arg(long)]
    yes: bool,
}

#[derive(Args)]
pub struct KeyArgs {
    /// Prints INNSHIP_PUBLIC_KEY, INNSHIP_BACKUP_PUBLIC_KEY and INNSHIP_KEY_EPOCH as shell assignments, such as for
    /// $GITHUB_ENV.
    #[arg(long)]
    env: bool,
}

#[derive(Subcommand)]
pub enum Backup {
    /// Checks the backup key is where innship.toml says, and is the project's current one.
    Check,
    /// Shows the backup key as a sheet to write down.
    Sheet,
    /// Stores the backup key where innship.toml says, from its sheet or from INNSHIP_BACKUP_KEY.
    Restore {
        /// Reads the key from INNSHIP_BACKUP_KEY instead of asking for the sheet.
        #[arg(long)]
        from_env: bool,
    },
    /// Moves the project to a new backup key, signed with the current one and co-signed by CI. If a rotation signed
    /// with only the backup key is waiting to take effect, this replaces it.
    Rotate {
        /// Signs with only the backup key, for when CI's signing key is lost. The new backup key takes effect after
        /// the wait.
        #[arg(long)]
        backup_only: bool,
        #[arg(long)]
        yes: bool,
    },
}

const SECRETS: &[(&str, &str)] = &[
    ("github", "GitHub Actions secrets, set with gh"),
    ("1password", "a 1Password vault that CI reads with a service account"),
    ("gitlab", "GitLab CI/CD variables, set with glab"),
    ("command", "your own command"),
    ("manual", "innship shows each secret and you set it"),
];
const TRIGGERS: &[(&str, &str)] = &[
    ("github", "a GitHub Actions workflow, started with gh"),
    ("gitlab", "a GitLab pipeline, started with glab"),
    ("command", "your own command"),
    ("manual", "you start it, and innship waits"),
    ("none", "innship tells you what to run in CI"),
];
const CREDENTIALS: &[(&str, &str)] = &[
    ("r2", "Cloudflare R2 API tokens"),
    ("aws", "AWS IAM access keys, with the aws CLI"),
    ("command", "your own command"),
    ("manual", "you make them and paste them in"),
    ("none", "innship leaves storage credentials alone"),
];
const LOCKS: &[(&str, &str)] = &[
    ("r2", "an R2 bucket lock rule"),
    ("aws", "an IAM policy that denies CI writes under keys/"),
    ("manual", "you set it up"),
    ("none", "no protection"),
];
const BACKUPS: &[(&str, &str)] = &[
    (
        "1password",
        "a 1Password vault CI can't read, unlocked with Touch ID or your password",
    ),
    ("keychain", "the system keychain"),
    ("file", "a file encrypted with a passphrase"),
    ("env", "you keep it and set INNSHIP_BACKUP_KEY"),
];

/// Makes a project's keys, or a key group's, and puts each where it belongs, then writes innship.toml.
pub fn init(cli: &Cli, args: &InitArgs) -> Result<()> {
    let path = cli.config.clone().unwrap_or_else(|| PathBuf::from("innship.toml"));
    let existing = if path.exists() {
        Config::load(Some(&path))?
    } else {
        Config::default()
    };
    let scope = Scope::load(cli, existing.clone())?;
    scope.owns_keys()?;
    let group = scope.is_group();
    for member in &scope.members {
        if member.public_key.is_none() {
            continue;
        }
        if !args.replace {
            bail!(
                "{}already has a signing key; use innship rotate to replace it, innship backup to look after the backup \
                 key, or --replace if nothing has been published with it",
                scope.label(member)
            );
        }
        ensure_unpublished(cli, member)?;
    }
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let mut document: DocumentMut = text.parse().with_context(|| format!("{} isn't valid", path.display()))?;

    let name = pick(args.name.as_deref(), existing.name.as_deref(), || {
        prompt::ask(
            if group {
                "What should the keys these projects share be called?"
            } else {
                "What's the project called?"
            },
            None,
        )
    })?;
    set_missing(&mut document, "name", value(&name));
    if existing.projects.is_empty() {
        let storage = pick(cli.storage.as_deref(), existing.storage.as_deref(), || {
            prompt::ask("Where are releases stored, as s3://bucket/prefix or file:///dir?", None)
        })?;
        let url = match pick(args.url.as_deref(), existing.url.as_deref(), || match prompt::interactive() {
            true => prompt::ask("Where is that storage served publicly? Leave it empty if it isn't yet.", Some("")),
            false => Ok(String::new()),
        })? {
            url if url.is_empty() => None,
            url => Some(url),
        };
        let context = existing.context.clone().unwrap_or_else(|| format!("{name}/v1\n"));
        set_missing(&mut document, "context", one_line(&context)?);
        set_missing(&mut document, "storage", value(&storage));
        if let Some(url) = &url {
            set_missing(&mut document, "url", value(url));
        }
    }

    let keys = &existing.keys;
    let roles = [
        (
            "secrets",
            args.secrets.as_deref(),
            keys.secrets.as_deref(),
            "Where does CI read its secrets?",
            SECRETS,
        ),
        (
            "trigger",
            args.trigger.as_deref(),
            keys.trigger.as_deref(),
            "How should innship start innship resign and innship cosign in CI?",
            TRIGGERS,
        ),
        (
            "storage_credentials",
            args.storage_credentials.as_deref(),
            keys.storage_credentials.as_deref(),
            "How should innship replace CI's storage credentials?",
            CREDENTIALS,
        ),
        (
            "lock",
            args.lock.as_deref(),
            keys.lock.as_deref(),
            "How should rotations be protected in storage?",
            LOCKS,
        ),
        (
            "backup",
            args.backup.as_deref(),
            keys.backup.as_deref(),
            "Where should the backup key be kept?",
            BACKUPS,
        ),
    ];
    for (role, flag, configured, question, options) in roles {
        let choice = pick(flag, configured, || prompt::choose(question, options))?;
        if !options.iter().any(|(option, _)| *option == choice) {
            let values: Vec<&str> = options.iter().map(|(value, _)| *value).collect();
            bail!("{role} = {choice:?} isn't one of {}", values.join(", "));
        }
        table(&mut document, &["keys"])[role] = value(choice);
    }
    ask_provider_settings(&mut document)?;
    if existing.projects.is_empty() {
        document["keys"]["epoch"] = value(0);
    } else {
        for id in existing.projects.keys() {
            table(&mut document, &["projects", id])["epoch"] = value(0);
        }
    }

    let config = Config::parse(&document.to_string(), &path)?;
    let scope = Scope {
        members: config.every_project()?,
        config,
        partial: false,
    };
    let keys = &scope.config.keys;
    keys.check_separation()?;
    let project = scope.provider()?;
    let holder = keys.backup_holder(&project)?;
    let secrets = keys.secret_store(&project)?;
    let issuer = keys.credential_issuer(&project)?;
    let locks = locks(&scope)?;

    ui::heading(format!("Setting up {name}"));
    if group {
        let names: Vec<&str> = scope.members.iter().filter_map(|m| m.name.as_deref()).collect();
        ui::bullet(format!("one signing key and one backup key for {}", names.join(", ")));
    }
    ui::bullet(format!("the backup key goes in {}", holder.describe()));
    ui::bullet(format!("the signing key goes in {}", secrets.describe()));
    if let Some(issuer) = &issuer {
        ui::bullet(format!(
            "new storage credentials come from {}, and go in the same place",
            issuer.describe()
        ));
    }
    for (_, lock) in &locks {
        ui::bullet(format!("rotations are protected by {}", lock.describe()));
    }
    eprintln!();
    if !prompt::confirm("Go ahead?", args.yes)? {
        bail!("nothing was changed");
    }

    let backup = SecretKey::from_seed(random_seed()?);
    holder.store(&backup)?;
    ui::done(format!("stored the backup key in {}", holder.describe()));
    write_down(&backup, holder.as_ref())?;

    let signing = SecretKey::from_seed(random_seed()?);
    secrets.set(keys::SIGNING_KEY, &signing.encode())?;
    ui::done(format!("stored the signing key in {}", secrets.describe()));

    if let Some(issuer) = &issuer {
        let credentials = issuer.issue(&format!("{}epoch 0", project.credential_prefix()))?;
        secrets.set(keys::ACCESS_KEY_ID, &credentials.access_key_id)?;
        secrets.set(keys::SECRET_ACCESS_KEY, &credentials.secret_access_key)?;
        ui::done(format!(
            "made storage credentials {} and stored them for CI",
            ui::em(&credentials.access_key_id)
        ));
    }
    for (_, lock) in &locks {
        lock.ensure()?;
        ui::done(format!("protected rotations with {}", lock.describe()));
    }

    set_key(&mut document, &scope.config.dir, "public_key", &signing.public().encode());
    set_key(&mut document, &scope.config.dir, "backup_key", &backup.public().encode());
    std::fs::write(&path, document.to_string()).with_context(|| format!("couldn't write {}", path.display()))?;
    ui::done(format!("wrote {}", ui::em(path.display())));
    for (file, contents) in workflows(&scope.config, &project)? {
        if file.exists() {
            ui::note(format!("left {} as it was", ui::em(file.display())));
            continue;
        }
        std::fs::create_dir_all(file.parent().expect("workflows have a directory"))?;
        std::fs::write(&file, contents)?;
        ui::done(format!("wrote {}", ui::em(file.display())));
    }
    if keys.trigger.as_deref() == Some("gitlab") {
        ui::heading("Add this job to .gitlab-ci.yml so innship can start it:");
        eprintln!("\n{}", gitlab_job(&scope.config));
    }
    ui::next(format!(
        "commit innship.toml{}. Your app pins the keys {} prints.",
        workflow_note(keys),
        ui::em("innship key --env")
    ));
    Ok(())
}

/// Refuses to replace the keys of a project that has published anything with them.
fn ensure_unpublished(cli: &Cli, member: &Config) -> Result<()> {
    let fetch = fetcher(cli, member)?;
    if fetch(INDEX)?.is_some() || fetch(&rotation_key(1))?.is_some() {
        bail!(
            "{} has published releases or rotations, so its keys can't be replaced; use innship rotate",
            member.name()?
        );
    }
    Ok(())
}

/// Sets a public key field, writing the key into the file the field names when it names one.
/// A string value that stays on one line, with `\n` escaped, where toml_edit would write a multi-line string.
fn one_line(text: &str) -> Result<Item> {
    let value: toml_edit::Value = serde_json::to_string(text)?.parse()?;
    Ok(Item::Value(value.decorated(" ", "")))
}

fn set_missing(document: &mut DocumentMut, field: &str, item: Item) {
    if document.get(field).is_none() {
        document[field] = item;
    }
}

fn set_key(document: &mut DocumentMut, dir: &Path, field: &str, key: &str) {
    if let Some(path) = document.get(field).and_then(Item::as_str)
        && PublicKey::parse(path.trim()).is_err()
    {
        let path = dir.join(path);
        if std::fs::write(&path, format!("{key}\n")).is_ok() {
            return;
        }
    }
    document[field] = value(key);
}

/// The rotation protection for each project in scope, if `lock` is set.
fn locks(scope: &Scope) -> Result<Vec<(String, Box<dyn keys::Lock>)>> {
    let mut locks = Vec::new();
    for member in &scope.members {
        if let Some(lock) = scope.config.keys.lock(&keys::Project::from_config(member)?)? {
            locks.push((member.name()?.to_owned(), lock));
        }
    }
    Ok(locks)
}

/// Moves the project to a new signing key. With `--revoke-since`, `--credentials` and a lock, it's a breach response.
pub fn rotate(cli: &Cli, config: Config, args: &RotateArgs) -> Result<()> {
    let since = args.revoke_since.as_deref().map(parse_time).transpose()?;
    let plan = Rotation {
        since,
        to: args.to.as_deref(),
        credentials: args.credentials,
        breach: false,
        backup_only: args.backup_only,
        resign: !args.no_resign,
        yes: args.yes,
    };
    run_rotation(cli, config, plan)
}

/// Retires a leaked signing key and everything it might have published, and replaces CI's storage credentials.
pub fn breach(cli: &Cli, config: Config, args: &BreachArgs) -> Result<()> {
    let plan = Rotation {
        since: Some(parse_time(&args.since)?),
        to: None,
        credentials: true,
        breach: true,
        backup_only: true,
        resign: !args.no_resign,
        yes: args.yes,
    };
    run_rotation(cli, config, plan)
}

struct Rotation<'a> {
    since: Option<u64>,
    to: Option<&'a str>,
    credentials: bool,
    breach: bool,
    backup_only: bool,
    resign: bool,
    yes: bool,
}

fn run_rotation(cli: &Cli, config: Config, options: Rotation) -> Result<()> {
    let scope = Scope::load(cli, config)?;
    scope.owns_keys()?;
    let keys = &scope.config.keys;
    keys.check_separation()?;
    let provider = scope.provider()?;
    let holder = keys.backup_holder(&provider)?;
    let secrets = keys.secret_store(&provider)?;
    let issuer = if options.credentials {
        keys.credential_issuer(&provider)?
    } else {
        None
    };
    let locks = locks(&scope)?;
    let trigger = keys.trigger(&provider)?;
    let projects = scope.open(cli)?;
    let backup = holder.load()?;
    for project in &projects {
        let rotations = require_rotations(project)?;
        if !options.backup_only {
            check_cosignable(&project.config, rotations)?;
        }
        check_backup(&backup, holder.as_ref(), rotations)?;
    }

    let (new, to) = match options.to {
        Some(to) => (None, scope.config.public_key(Some(to))?.context("name the new public key")?),
        None => {
            let key = SecretKey::from_seed(random_seed()?);
            let public = key.public();
            (Some(key), public)
        }
    };
    let mut planned = Vec::new();
    for project in &projects {
        let rotations = require_rotations(project)?;
        let known = rotations.keys(&project.first)?;
        if to == rotations.trusted.backup {
            bail!("the new signing key can't be the backup key");
        }
        if known.contains(&to) {
            bail!("that key has signed this project's releases before; make a new one with innship keygen");
        }
        warn_skipped(rotations);
        let plan = project.releases().plan_rotation(&to, rotations.next, &known, options.since)?;
        let label = scope.label(&project.config);
        let rotation = &plan.rotation;
        ui::heading(format!(
            "{label}Rotation {} moves {} from key epoch {} to the new key {}",
            rotation.epoch,
            rotation.name,
            project.epoch,
            ui::em(fingerprint(&to))
        ));
        eprintln!("It keeps {} releases:", rotation.releases.len());
        for key in rotation.releases.keys() {
            ui::bullet(ui::em(release_name(key)));
        }
        if !plan.dropped.is_empty() {
            eprintln!("It drops {}, and resign revokes them:", plan.dropped.len());
            for (key, why) in &plan.dropped {
                ui::bullet(format!("{}, which {why}", ui::yellow(release_name(key))));
            }
        }
        describe_pending(rotations);
        planned.push(plan.rotation);
    }
    ui::heading("Then");
    if !options.backup_only {
        ui::bullet(format!(
            "CI co-signs the rotation with the current signing key, {}",
            describe_trigger(trigger.as_deref())
        ));
    }
    match &new {
        Some(_) => ui::bullet(format!("the new signing key goes in {}", secrets.describe())),
        None => ui::bullet("you store the new signing key for CI yourself"),
    }
    if let Some(issuer) = &issuer {
        ui::bullet(format!(
            "CI gets new storage credentials from {}, and the old ones are revoked",
            issuer.describe()
        ));
    }
    if options.breach {
        for (_, lock) in &locks {
            ui::bullet(format!("rotations are protected by {}", lock.describe()));
        }
    }
    match (&trigger, options.resign) {
        (Some(trigger), true) => ui::bullet(format!("innship resign runs through {}", trigger.describe())),
        _ => ui::bullet("you run innship resign in CI"),
    }
    eprintln!();
    let wait = projects
        .iter()
        .filter_map(|p| p.rotations.as_ref())
        .map(|r| r.wait)
        .max()
        .unwrap_or_default();
    if options.backup_only {
        ui::warn(format!(
            "only the backup key signs it, so clients stop trusting the old key as soon as it's written, and trust the \
             new one {} later. Until then they get no updates.",
            describe_wait(wait)
        ));
    } else {
        eprintln!("Clients move to the new key as soon as the rotation is written.");
    }
    eprintln!("{}", ui::bold("A rotation can't be changed or removed."));
    if !prompt::confirm("Go ahead?", options.yes)? {
        bail!("nothing was changed");
    }

    let pairs: Vec<(&Project, &KeyRotation)> = projects.iter().zip(&planned).collect();
    let cosignatures = match options.backup_only {
        true => vec![None; planned.len()],
        false => get_cosignatures(&pairs, &backup, trigger.as_deref())?
            .into_iter()
            .map(Some)
            .collect(),
    };
    if let Some(new) = &new {
        secrets.set(keys::SIGNING_KEY, &new.encode())?;
        ui::done(format!("stored the new signing key in {}", secrets.describe()));
    }
    for ((project, rotation), cosignature) in pairs.iter().zip(&cosignatures) {
        write_rotation(project, rotation, &backup, cosignature.as_deref())?;
    }

    if let Some(issuer) = &issuer {
        let epoch = planned.iter().map(|r| r.epoch).max().unwrap_or_default();
        let credentials = issuer.issue(&format!("{}epoch {epoch}", provider.credential_prefix()))?;
        secrets.set(keys::ACCESS_KEY_ID, &credentials.access_key_id)?;
        secrets.set(keys::SECRET_ACCESS_KEY, &credentials.secret_access_key)?;
        ui::done(format!(
            "made storage credentials {} and stored them for CI",
            ui::em(&credentials.access_key_id)
        ));
        for revoked in issuer.revoke_others(&credentials)? {
            ui::done(format!("revoked the storage credentials {}", ui::em(revoked)));
        }
    }
    for (_, lock) in &locks {
        if options.breach {
            lock.ensure()?;
            ui::done(format!("rotations are protected by {}", lock.describe()));
        } else if !lock.check()? {
            ui::warn(format!(
                "rotations aren't protected yet; run innship breach, or set up {}",
                lock.describe()
            ));
        }
    }
    match (&trigger, options.resign) {
        (Some(trigger), true) => {
            ui::step(format!("starting {} through {}", ui::em("innship resign"), trigger.describe()));
            trigger
                .run(Task::Resign)
                .context("the rotation is written, but innship resign didn't finish in CI; run it there once it can")?;
            ui::done("CI re-signed the releases with the new key");
        }
        _ => ui::warn(format!(
            "run {} in CI with the new signing key; until then, clients get no updates",
            ui::em("innship resign")
        )),
    }
    if options.backup_only {
        ui::note(format!(
            "clients trust the new key from {}. Until then they get no updates.",
            describe_time(unix_now() + wait)
        ));
    }
    let epochs: Vec<String> = planned.iter().map(|r| r.epoch.to_string()).collect();
    ui::next(format!(
        "commit innship.toml, which now expects key epoch {}. New builds should pin the keys {} prints.",
        epochs.join(", "),
        ui::em("innship key --env")
    ));
    if options.breach {
        ui::heading("What innship can't do for you");
        ui::bullet(format!(
            "replace every other secret CI could read, such as signing certificates, tokens and {}",
            ui::em("INNSHIP_CONTENT_SECRET")
        ));
        if keys.secrets.as_deref() == Some("1password") {
            ui::bullet("replace the 1Password service account token CI uses, since it could read the old signing key");
        }
        if keys.storage_credentials.as_deref().is_none_or(|c| c == "none") {
            ui::bullet("replace CI's storage credentials, since storage_credentials isn't set");
        }
        ui::bullet("find out how CI was breached before publishing again");
    }
    Ok(())
}

/// Refuses to ask CI for a co-signature it can't give: while this project's own rotation signed with only the backup
/// key is waiting, CI already holds the new signing key, and only the old one may co-sign.
fn check_cosignable(config: &Config, rotations: &Rotations) -> Result<()> {
    if let Some(pending) = &rotations.pending
        && config.keys.epoch == Some(pending.epoch)
    {
        bail!(
            "rotation {} is waiting to take effect until {}, and CI's signing key can't co-sign until then; run this \
             afterwards, or pass --backup-only",
            pending.epoch,
            describe_time(rotations.takes_effect().unwrap_or_default())
        );
    }
    Ok(())
}

fn describe_pending(rotations: &Rotations) {
    if let Some(pending) = &rotations.pending {
        ui::note(format!(
            "it replaces rotation {}, which only the backup key signed and which would take effect {}",
            pending.epoch,
            describe_time(rotations.takes_effect().unwrap_or_default())
        ));
    }
}

fn describe_trigger(trigger: Option<&dyn Trigger>) -> String {
    match trigger {
        Some(trigger) => format!("through {}", trigger.describe()),
        None => "when you run innship cosign there".into(),
    }
}

/// Drafts each rotation signed with the backup key, has CI co-sign them all with the trusted signing key in one job,
/// and returns the co-signatures.
fn get_cosignatures(pairs: &[(&Project, &KeyRotation)], backup: &SecretKey, trigger: Option<&dyn Trigger>) -> Result<Vec<Vec<u8>>> {
    let mut drafts = Vec::new();
    for (project, rotation) in pairs {
        let json = project.releases().stage_rotation(rotation, backup)?;
        ui::done(format!("drafted {}", ui::em(release::draft_key(rotation.epoch))));
        drafts.push(json);
    }
    let _waiting = match trigger {
        Some(trigger) => {
            ui::step(format!("starting {} through {}", ui::em("innship cosign"), trigger.describe()));
            trigger.run(Task::Cosign).context("innship cosign didn't finish in CI")?;
            None
        }
        None => Some(ui::Progress::start(format!(
            "run {} in CI now; waiting for its signature",
            ui::em("innship cosign")
        ))),
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(if trigger.is_some() { 0 } else { 3600 });
    let mut cosignatures = vec![None; pairs.len()];
    loop {
        for (((project, rotation), json), cosignature) in pairs.iter().zip(&drafts).zip(cosignatures.iter_mut()) {
            if cosignature.is_none() {
                let trusted = &require_rotations(project)?.trusted.key;
                *cosignature = project.releases().cosignature(rotation.epoch, json, trusted)?;
            }
        }
        if cosignatures.iter().all(Option::is_some) {
            drop(_waiting);
            for (project, rotation) in pairs {
                ui::done(format!("CI co-signed rotation {} of {}", rotation.epoch, project.config.name()?));
            }
            return Ok(cosignatures.into_iter().flatten().collect());
        }
        if std::time::Instant::now() >= deadline {
            let (project, rotation) = pairs[cosignatures.iter().position(Option::is_none).expect("one is missing")];
            bail!(
                "CI didn't co-sign rotation {} of {} with the signing key {}; check that innship cosign ran with it",
                rotation.epoch,
                project.config.name()?,
                fingerprint(&require_rotations(project)?.trusted.key)
            );
        }
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
}

fn write_rotation(project: &Project, rotation: &KeyRotation, backup: &SecretKey, cosignature: Option<&[u8]>) -> Result<()> {
    let releases = project.releases();
    releases.write_rotation(rotation, backup, cosignature)?;
    ui::done(format!("wrote {}", ui::em(rotation_key(rotation.epoch))));
    if cosignature.is_some() {
        releases.clear_draft(rotation.epoch)?;
    }
    record_epoch(&project.config, rotation.epoch)
}

/// Checks that storage holds exactly the rotations innship.toml expects, and that everything else holds together.
pub fn watch(cli: &Cli, config: Config) -> Result<()> {
    let scope = Scope::load(cli, config)?;
    let mut problems = Vec::new();
    let mut fine = Vec::new();
    let mut skipped = std::collections::BTreeSet::new();
    for member in &scope.members {
        let label = scope.label(member);
        let lock = match scope.config.keys.lock.as_deref() {
            Some("r2" | "aws") => match scope.config.keys.lock(&keys::Project::from_config(member)?) {
                Ok(lock) => lock,
                Err(error) => {
                    if skipped.insert(format!("{error:#}")) {
                        ui::note(format!("skipped the lock check: {error:#}"));
                    }
                    None
                }
            },
            _ => None,
        };
        let (found, ok) = watch_one(cli, member, lock.as_deref())?;
        problems.extend(found.into_iter().map(|problem| format!("{label}{problem}")));
        fine.push(format!("{label}{ok}"));
    }
    if problems.is_empty() {
        for line in fine {
            ui::done(line);
        }
        return Ok(());
    }
    for problem in &problems {
        ui::problem(problem);
    }
    bail!(
        "{} problem{} with {}'s keys",
        problems.len(),
        if problems.len() == 1 { "" } else { "s" },
        scope.config.name()?
    )
}

fn watch_one(cli: &Cli, config: &Config, lock: Option<&dyn keys::Lock>) -> Result<(Vec<String>, String)> {
    let (rotations, context) = read_rotations(cli, config)?;
    let expected = config.keys.epoch.unwrap_or(0);
    let mut problems = Vec::new();
    for epoch in &rotations.skipped {
        problems.push(format!(
            "{} isn't a rotation signed with the backup key, so something other than innship wrote it",
            rotation_key(*epoch)
        ));
    }
    for epoch in &rotations.overridden {
        ui::note(format!(
            "rotation {epoch}, signed with only the backup key, was replaced before it took effect"
        ));
    }
    let latest = rotations.target_epoch();
    match &rotations.pending {
        Some(pending) if pending.epoch != expected => problems.push(format!(
            "rotation {} was signed with only the backup key, and nobody here wrote it, so the backup key has leaked; \
             clients get no updates, and trust its key from {} unless you run innship backup rotate before then",
            pending.epoch,
            describe_time(rotations.takes_effect().unwrap_or_default())
        )),
        Some(pending) => ui::note(format!(
            "rotation {} takes effect {}; until then clients get no updates",
            pending.epoch,
            describe_time(rotations.takes_effect().unwrap_or_default())
        )),
        None if latest > expected => problems.push(format!(
            "storage has rotation {latest}, but innship.toml expects {expected}; if nobody here ran innship rotate, \
             the backup key and the signing key have both leaked"
        )),
        None if latest < expected => problems.push(format!("innship.toml expects rotation {expected}, but storage only has {latest}")),
        None => {}
    }
    let index = fetcher(cli, config)?;
    if let (Some((bytes, _)), Some((signature, _))) = (index(INDEX)?, index(&format!("{INDEX}{SIG}"))?)
        && !rotations.target()?.verify(&context, &bytes, &signature)
    {
        problems.push("the release list isn't signed with the current key; run innship resign in CI".into());
    }
    if let Some(lock) = lock {
        match lock.check() {
            Ok(false) => problems.push("rotations aren't protected in storage; run innship breach or set up the lock".into()),
            Ok(true) => {}
            Err(error) => ui::note(format!("skipped the lock check: {error:#}")),
        }
    }
    let ok = format!("key epoch {latest}, signing key {}", fingerprint(&rotations.target()?));
    Ok((problems, ok))
}

/// Prints the keys a build should pin.
pub fn key(cli: &Cli, config: Config, args: &KeyArgs) -> Result<()> {
    let scope = Scope::load(cli, config)?;
    let rotations = shared_rotations(cli, &scope, true)?;
    let trusted = &rotations.trusted;
    if args.env {
        println!("INNSHIP_PUBLIC_KEY={}", trusted.key.encode());
        println!("INNSHIP_BACKUP_PUBLIC_KEY={}", trusted.backup.encode());
        println!("INNSHIP_KEY_EPOCH={}", trusted.epoch);
        println!("INNSHIP_ROTATION_WAIT={}", rotations.wait);
    } else {
        println!("{}", trusted.key.encode());
        eprintln!("{}", ui::dim(format!("key epoch {}, {}", trusted.epoch, fingerprint(&trusted.key))));
    }
    if let Some(pending) = &rotations.pending {
        ui::note(format!(
            "rotation {} is waiting to take effect until {}; these are the keys before it",
            pending.epoch,
            describe_time(rotations.takes_effect().unwrap_or_default())
        ));
    }
    Ok(())
}

/// The rotations of every project in scope, which must agree on their keys, and with `epochs`, on their epoch too.
fn shared_rotations(cli: &Cli, scope: &Scope, epochs: bool) -> Result<Rotations> {
    let mut shared: Option<Rotations> = None;
    for member in &scope.members {
        let (rotations, _) = read_rotations(cli, member)?;
        if let Some(first) = &shared {
            let (a, b) = (&first.trusted, &rotations.trusted);
            if a.key != b.key || a.backup != b.backup || (epochs && a.epoch != b.epoch) {
                bail!(
                    "the projects of {} don't share the same keys{}; look at each with innship watch",
                    scope.config.name()?,
                    if epochs { " and epoch" } else { "" }
                );
            }
        } else {
            shared = Some(rotations);
        }
    }
    shared.context("the key group has no projects")
}

pub fn backup(cli: &Cli, config: Config, command: &Backup) -> Result<()> {
    if let Backup::Rotate { backup_only, yes } = command {
        return rotate_backup(cli, config, *backup_only, *yes);
    }
    let scope = Scope::load(cli, config)?;
    let rotations = shared_rotations(cli, &scope, false)?;
    let holder = scope.config.keys.backup_holder(&scope.provider()?)?;
    match command {
        Backup::Check => {
            load_backup(holder.as_ref(), &rotations)?;
            ui::done(format!("the backup key in {} is the current one", holder.describe()));
        }
        Backup::Sheet => write_down(&load_backup(holder.as_ref(), &rotations)?, holder.as_ref())?,
        Backup::Restore { from_env } => {
            let key = if *from_env {
                Config::backup_secret()?
            } else {
                sheet::decode(&prompt::hidden("Type the backup key sheet:")?)?
            };
            if key.public() != rotations.trusted.backup {
                bail!("that isn't the current backup key");
            }
            holder.store(&key)?;
            ui::done(format!("stored the backup key in {}", holder.describe()));
        }
        Backup::Rotate { .. } => unreachable!("handled above"),
    }
    Ok(())
}

fn rotate_backup(cli: &Cli, config: Config, backup_only: bool, yes: bool) -> Result<()> {
    let scope = Scope::load(cli, config)?;
    scope.owns_keys()?;
    let provider = scope.provider()?;
    let holder = scope.config.keys.backup_holder(&provider)?;
    let trigger = scope.config.keys.trigger(&provider)?;
    let projects = scope.open(cli)?;
    let old = holder.load()?;
    let new = SecretKey::from_seed(random_seed()?);
    let mut planned = Vec::new();
    for project in &projects {
        let rotations = require_rotations(project)?;
        if !backup_only {
            check_cosignable(&project.config, rotations)?;
        }
        check_backup(&old, holder.as_ref(), rotations)?;
        warn_skipped(rotations);
        let rotation = KeyRotation {
            schema: SCHEMA,
            name: project.config.name()?.to_owned(),
            epoch: rotations.next,
            key: rotations.trusted.key.encode(),
            issued: unix_now(),
            releases: Default::default(),
            backup: Some(new.public().encode()),
        };
        ui::heading(format!(
            "{}Rotation {} keeps the signing key and moves to the new backup key {}, kept in {}",
            scope.label(&project.config),
            rotation.epoch,
            ui::em(fingerprint(&new.public())),
            holder.describe()
        ));
        describe_pending(rotations);
        planned.push(rotation);
    }
    let wait = projects
        .iter()
        .filter_map(|p| p.rotations.as_ref())
        .map(|r| r.wait)
        .max()
        .unwrap_or_default();
    eprintln!();
    if backup_only {
        ui::warn(format!(
            "only the backup key signs it, so clients get no updates until it takes effect {} later",
            describe_wait(wait)
        ));
    } else {
        eprintln!(
            "CI co-signs it with the current signing key {}, and it takes effect at once.",
            describe_trigger(trigger.as_deref())
        );
    }
    eprintln!(
        "{}",
        ui::bold("The old backup key can't sign anything after it. A rotation can't be changed or removed.")
    );
    if !prompt::confirm("Go ahead?", yes)? {
        bail!("nothing was changed");
    }
    let pairs: Vec<(&Project, &KeyRotation)> = projects.iter().zip(&planned).collect();
    let cosignatures = match backup_only {
        true => vec![None; planned.len()],
        false => get_cosignatures(&pairs, &old, trigger.as_deref())?.into_iter().map(Some).collect(),
    };
    for ((project, rotation), cosignature) in pairs.iter().zip(&cosignatures) {
        write_rotation(project, rotation, &old, cosignature.as_deref())?;
    }
    if let Err(error) = holder.store(&new) {
        ui::problem(format!("couldn't store the new backup key in {}: {error:#}", holder.describe()));
        ui::warn("write it down now; it's the backup key from here on");
        write_down(&new, holder.as_ref())?;
        return Err(error);
    }
    ui::done(format!("stored the new backup key in {}", holder.describe()));
    write_down(&new, holder.as_ref())?;
    ui::next("commit innship.toml, which now expects the new key epoch. Throw away any copy of the old backup key.");
    Ok(())
}

fn require_rotations(project: &Project) -> Result<&Rotations> {
    project
        .rotations
        .as_ref()
        .context("set backup_key in innship.toml to the backup public key, or run innship init")
}

/// Reads the rotations from the public URL when there is one, so it works without storage credentials.
fn read_rotations(cli: &Cli, config: &Config) -> Result<(Rotations, Vec<u8>)> {
    let context = config.context(None)?;
    let first = config.require_public_key()?;
    let backup = config
        .backup_public_key()?
        .context("set backup_key in innship.toml to the backup public key, or run innship init")?;
    let start = Trusted {
        key: first,
        backup,
        epoch: 0,
    };
    let fetch = fetcher(cli, config)?;
    let rotations = release::walk_rotations(config.name()?, &context, start, config.rotation_wait()?, fetch)?;
    Ok((rotations, context))
}

/// Reads one storage key with when it was uploaded, or None when it's missing.
type Fetch = Box<dyn Fn(&str) -> Result<release::Fetched>>;

/// Reads storage keys over the public URL when innship.toml has one, otherwise from storage itself.
fn fetcher(cli: &Cli, config: &Config) -> Result<Fetch> {
    if cli.storage.is_none()
        && let Some(url) = &config.url
    {
        let base = url.trim_end_matches('/').to_owned();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .user_agent(concat!("innship/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        return Ok(Box::new(move |key| {
            let mut response = agent
                .get(format!("{base}/{key}"))
                .call()
                .with_context(|| format!("couldn't fetch {key}"))?;
            match response.status().as_u16() {
                404 | 403 => Ok(None),
                200 => {
                    let modified = response
                        .headers()
                        .get("last-modified")
                        .and_then(|value| value.to_str().ok())
                        .and_then(storage::parse_http_date);
                    Ok(Some((response.body_mut().with_config().limit(16 << 20).read_to_vec()?, modified)))
                }
                status => bail!("fetching {key} answered {status}"),
            }
        }));
    }
    let url = cli
        .storage
        .as_deref()
        .or(config.storage.as_deref())
        .context("set storage or url in innship.toml")?;
    let storage = crate::storage::Storage::open(url, config)?;
    let dated: std::collections::BTreeMap<String, Option<u64>> = storage.list_dated(innship_core::KEYS)?.into_iter().collect();
    Ok(Box::new(move |key| {
        Ok(storage.get(key)?.map(|bytes| (bytes, dated.get(key).copied().flatten())))
    }))
}

fn load_backup(holder: &dyn BackupHolder, rotations: &Rotations) -> Result<SecretKey> {
    let key = holder.load()?;
    check_backup(&key, holder, rotations)?;
    Ok(key)
}

fn check_backup(key: &SecretKey, holder: &dyn BackupHolder, rotations: &Rotations) -> Result<()> {
    if key.public() != rotations.trusted.backup {
        bail!(
            "the backup key in {} isn't the project's current one (epoch {}); restore it with innship backup restore",
            holder.describe(),
            rotations.trusted.epoch
        );
    }
    Ok(())
}

fn warn_skipped(rotations: &Rotations) {
    for epoch in &rotations.skipped {
        ui::warn(format!(
            "{} isn't signed with the backup key, so something else can write under keys/",
            ui::em(rotation_key(*epoch))
        ));
    }
}

/// Shows the backup key sheet and waits until its last group is typed back.
fn write_down(key: &SecretKey, holder: &dyn BackupHolder) -> Result<()> {
    if !prompt::interactive() {
        ui::warn(format!(
            "run {} in a terminal and write the backup key down",
            ui::em("innship backup sheet")
        ));
        return Ok(());
    }
    let sheet = sheet::encode(key);
    let advice = format!(
        "Write the backup key down and keep it somewhere safe, away from this computer. It's the way back if {} is lost.",
        holder.describe()
    );
    let question = "Type its last four characters to show you've written it down:";
    let mismatch = "That doesn't match. Check what you wrote.";
    eprintln!("\n{advice}\n\n    {}\n", ui::bold(&sheet));
    let mut printed = format!("{advice}\n\n    {sheet}\n\n");
    loop {
        let typed = prompt::hidden(question)?;
        printed += &format!("{question} \n");
        if typed.trim().eq_ignore_ascii_case(sheet::last_group(&sheet)) {
            break;
        }
        eprintln!("{}", ui::yellow(mismatch));
        printed += &format!("{mismatch}\n");
    }
    prompt::erase(&printed);
    ui::done("the backup key is written down");
    Ok(())
}

/// Asks for the settings the chosen providers need that innship.toml doesn't have yet.
fn ask_provider_settings(document: &mut DocumentMut) -> Result<()> {
    let chosen = |role: &str| document["keys"][role].as_str().unwrap_or_default().to_owned();
    let (secrets, trigger, credentials, lock, backup) = (
        chosen("secrets"),
        chosen("trigger"),
        chosen("storage_credentials"),
        chosen("lock"),
        chosen("backup"),
    );
    let mut needs: Vec<(&[&str], &str, Option<&str>)> = Vec::new();
    if secrets == "1password" {
        needs.push((
            &["keys", "1password", "vault"],
            "Which 1Password vault does CI's service account read?",
            None,
        ));
    }
    if backup == "1password" {
        needs.push((
            &["keys", "1password", "backup_vault"],
            "Which 1Password vault keeps the backup key? CI must not be able to read it.",
            Some(keys::onepassword::DEFAULT_BACKUP_VAULT),
        ));
    }
    if secrets == "gitlab" || trigger == "gitlab" {
        needs.push((&["keys", "gitlab", "project"], "Which GitLab project, as group/project?", None));
    }
    if credentials == "r2" || lock == "r2" {
        needs.push((&["keys", "r2", "account_id"], "What's the Cloudflare account id?", None));
    }
    if credentials == "aws" || lock == "aws" {
        needs.push((&["keys", "aws", "user"], "Which IAM user does CI sign in as?", None));
    }
    if secrets == "command" {
        needs.push((
            &["keys", "command", "set_secret"],
            "What command sets a CI secret? {name} is its name and the value arrives on stdin.",
            None,
        ));
    }
    if trigger == "command" {
        needs.push((
            &["keys", "command", "trigger"],
            "What command runs innship resign in CI and waits for it?",
            None,
        ));
    }
    if credentials == "command" {
        needs.push((
            &["keys", "command", "issue_credentials"],
            "What command makes storage credentials and prints them as JSON?",
            None,
        ));
    }
    for (path, question, default) in needs {
        let (parent, key) = path.split_at(path.len() - 1);
        let existing = table(document, parent).get(key[0]).and_then(Item::as_str).map(str::to_owned);
        if existing.is_none() {
            let answer = prompt::ask(question, default)?;
            table(document, parent)[key[0]] = value(answer);
        }
    }
    Ok(())
}

/// The table at `path`, made if it's missing.
fn table<'a>(document: &'a mut DocumentMut, path: &[&str]) -> &'a mut toml_edit::Table {
    let mut table = document.as_table_mut();
    for name in path {
        let item = table.entry(name).or_insert_with(toml_edit::table);
        if let Some(inline) = item.as_inline_table() {
            *item = Item::Table(inline.clone().into_table());
        }
        table = item.as_table_mut().expect("innship.toml sections are tables");
        table.set_implicit(true);
    }
    table
}

fn pick(flag: Option<&str>, configured: Option<&str>, ask: impl FnOnce() -> Result<String>) -> Result<String> {
    match flag.or(configured) {
        Some(value) => Ok(value.to_owned()),
        None => ask(),
    }
}

fn record_epoch(config: &Config, epoch: u64) -> Result<()> {
    let Some(path) = &config.path else {
        ui::warn(format!("set epoch = {epoch} under [keys] in innship.toml"));
        return Ok(());
    };
    config::edit(path, |document| match &config.project {
        Some(id) => table(document, &["projects", id])["epoch"] = value(epoch as i64),
        None => table(document, &["keys"])["epoch"] = value(epoch as i64),
    })
}

/// The CI workflow files `innship init` writes for GitHub.
fn workflows(config: &Config, project: &keys::Project) -> Result<Vec<(PathBuf, String)>> {
    let keys = &config.keys;
    let github = keys.trigger.as_deref() == Some("github") || keys.secrets.as_deref() == Some("github");
    if !github {
        return Ok(Vec::new());
    }
    let root = repository_root(&config.dir);
    let workflows = root.join(".github/workflows");
    let config_path = config
        .path
        .as_deref()
        .and_then(|path| std::path::absolute(path).ok())
        .and_then(|path| path.strip_prefix(std::path::absolute(&root).ok()?).ok().map(Path::to_owned))
        .unwrap_or_else(|| PathBuf::from("innship.toml"));
    let config_env = format!("          INNSHIP_CONFIG: {}\n", config_path.to_string_lossy().replace('\\', "/"));
    let environment = keys
        .github
        .environment
        .as_deref()
        .map(|e| format!("    environment: {e}\n"))
        .unwrap_or_default();
    let mut files = Vec::new();
    if keys.trigger.as_deref() == Some("github") {
        let workflow = keys.github.workflow.as_deref().unwrap_or(keys::github::DEFAULT_WORKFLOW);
        let mut secrets = String::new();
        let mut steps = String::new();
        let names = [keys::SIGNING_KEY, keys::ACCESS_KEY_ID, keys::SECRET_ACCESS_KEY];
        if keys.secrets.as_deref() == Some("1password") {
            let vault = keys.onepassword.vault.as_deref().unwrap_or("CI");
            let item = keys.onepassword.item.clone().unwrap_or_else(|| format!("{} CI", project.name));
            steps.push_str("      - uses: 1password/load-secrets-action@v2\n        with:\n          export-env: true\n        env:\n");
            steps.push_str("          OP_SERVICE_ACCOUNT_TOKEN: ${{ secrets.OP_SERVICE_ACCOUNT_TOKEN }}\n");
            for name in names {
                steps.push_str(&format!("          {name}: op://{vault}/{item}/{name}\n"));
            }
        } else {
            for name in names {
                secrets.push_str(&format!("          {name}: ${{{{ secrets.{name} }}}}\n"));
            }
        }
        files.push((
            workflows.join(workflow),
            format!(
                "name: innship keys\n\non:\n  workflow_dispatch:\n    inputs:\n      task:\n        description: innship resign or innship cosign\n        type: choice\n        options: [resign, cosign]\n        default: resign\n\npermissions:\n  contents: read\n\njobs:\n  keys:\n    runs-on: ubuntu-latest\n{environment}    steps:\n      - uses: actions/checkout@v5\n{steps}      - uses: innatical/ship@v0\n        with:\n          args: ${{{{ inputs.task }}}}\n        env:\n{config_env}{secrets}"
            ),
        ));
    }
    files.push((
        workflows.join("innship-watch.yml"),
        format!(
            "name: innship watch\n\non:\n  schedule:\n    - cron: \"17 * * * *\"\n  workflow_dispatch:\n\npermissions:\n  contents: read\n\njobs:\n  watch:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v5\n      - uses: innatical/ship@v0\n        with:\n          args: watch\n        env:\n{config_env}"
        ),
    ));
    Ok(files)
}

fn workflow_note(keys: &Keys) -> &'static str {
    let github = keys.trigger.as_deref() == Some("github") || keys.secrets.as_deref() == Some("github");
    if github { " and the workflows" } else { "" }
}

fn gitlab_job(config: &Config) -> String {
    let path = config
        .path
        .as_deref()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| "innship.toml".into());
    format!(
        "innship-keys:\n  rules:\n    - if: $INNSHIP_TASK == \"resign\" || $INNSHIP_TASK == \"cosign\"\n  script:\n    - curl -fsSL https://github.com/innatical/ship/raw/v0/setup/install.sh | bash\n    - INNSHIP_CONFIG={path} innship $INNSHIP_TASK\n"
    )
}

fn repository_root(dir: &Path) -> PathBuf {
    let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    let mut command = std::process::Command::new("git");
    command.args(["rev-parse", "--show-toplevel"]).current_dir(dir);
    keys::cli::run_with(&mut command, "git", None)
        .map(PathBuf::from)
        .unwrap_or_else(|_| dir.to_owned())
}

fn parse_time(text: &str) -> Result<u64> {
    storage::parse_time(text).with_context(|| format!("{text:?} isn't a time like 2026-12-20T14:30Z"))
}

fn random_seed() -> Result<[u8; 32]> {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    Ok(seed)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A Unix time as UTC, like 2026-12-24 14:30 UTC.
pub fn describe_time(unix: u64) -> String {
    let (days, seconds) = ((unix / 86_400) as i64, unix % 86_400);
    let (year, month, day) = civil_from_days(days);
    format!("{year}-{month:02}-{day:02} {:02}:{:02} UTC", seconds / 3600, seconds % 3600 / 60)
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

fn describe_wait(seconds: u64) -> String {
    match seconds {
        s if s >= 86_400 && s % 86_400 == 0 => format!("{} day{}", s / 86_400, if s == 86_400 { "" } else { "s" }),
        s if s >= 3600 && s % 3600 == 0 => format!("{} hour{}", s / 3600, if s == 3600 { "" } else { "s" }),
        s => format!("{s} seconds"),
    }
}

fn release_name(key: &str) -> &str {
    key.trim_end_matches(&format!("/{}", innship_core::MANIFEST))
}

/// A short name for a public key: the start of the SHA-256 of its base64.
pub fn fingerprint(key: &PublicKey) -> String {
    sha256_hex(key.encode().as_bytes())[..16].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_what_init_doesnt_need_to_change() {
        let mut document: DocumentMut = "name = \"app\" # mine\ncontext = \"app/release/v1\\n\"\n".parse().unwrap();
        set_missing(&mut document, "name", value("other"));
        set_missing(&mut document, "context", one_line("other/v1\n").unwrap());
        set_missing(&mut document, "storage", value("s3://bucket/app"));
        assert_eq!(
            document.to_string(),
            "name = \"app\" # mine\ncontext = \"app/release/v1\\n\"\nstorage = \"s3://bucket/app\"\n"
        );
        let mut fresh = DocumentMut::new();
        set_missing(&mut fresh, "context", one_line("app/v1\n").unwrap());
        assert_eq!(fresh.to_string(), "context = \"app/v1\\n\"\n");
    }

    #[test]
    fn nests_workflow_env_under_its_step() {
        for secrets in ["github", "1password"] {
            let text = format!("name = \"app\"\nstorage = \"s3://bucket/app\"\n[keys]\nsecrets = \"{secrets}\"\ntrigger = \"github\"\n");
            let config = Config::parse(&text, Path::new("/nonexistent/innship.toml")).unwrap();
            let project = keys::Project::from_config(&config).unwrap();
            let files = workflows(&config, &project).unwrap();
            assert_eq!(files.len(), 2);
            for (file, contents) in files {
                let lines: Vec<&str> = contents.lines().collect();
                let envs: Vec<usize> = (0..lines.len()).filter(|&i| lines[i].trim() == "env:").collect();
                assert!(!envs.is_empty(), "{}", file.display());
                for i in envs {
                    let depth = |line: &str| line.len() - line.trim_start().len();
                    let next = lines.get(i + 1).copied().unwrap_or_default();
                    assert_eq!(depth(next), depth(lines[i]) + 2, "{}:\n{contents}", file.display());
                }
            }
        }
    }

    #[test]
    fn describes_times_and_waits() {
        assert_eq!(describe_time(1_797_724_800 + 52_205), "2026-12-20 14:30 UTC");
        assert_eq!(describe_time(1_709_164_800), "2024-02-29 00:00 UTC");
        assert_eq!(describe_wait(3 * 86_400), "3 days");
        assert_eq!(describe_wait(3600), "1 hour");
        assert_eq!(describe_wait(90), "90 seconds");
    }
}
