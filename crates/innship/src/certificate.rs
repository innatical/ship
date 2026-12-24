//! Gives repositories this Mac's Developer ID certificate for CI, each encrypted with a password of its own.

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;

use crate::{
    keys::{GithubKeys, SecretStore, github::Github, prompt},
    ui,
};

const SECRET: &str = "APPLE_CERTIFICATE";
const KIND: &str = "Developer ID Application";

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Macos {
    /// The repositories `innship macos share` gives the certificate to, as `owner/repo`.
    #[serde(default)]
    pub repos: Vec<String>,
    /// The deployment environment to keep the secrets in, so its protection rules apply.
    pub environment: Option<String>,
    /// The secret holding the certificate, APPLE_CERTIFICATE by default. Its password goes in the same name with
    /// _PASSWORD added.
    pub certificate: Option<String>,
}

#[derive(clap::Args)]
pub struct Share {
    /// Repositories to share it with, as owner/repo. Defaults to repos in [macos] in innship.toml.
    repos: Vec<String>,
    /// The deployment environment to keep the secrets in.
    #[arg(long, value_name = "NAME")]
    env: Option<String>,
    /// The secret holding the certificate, APPLE_CERTIFICATE by default. Its password goes in the same name with _PASSWORD added.
    #[arg(long, value_name = "NAME")]
    secret: Option<String>,
    /// The certificate's serial number, or part of its name, instead of asking when this Mac has several.
    #[arg(long)]
    identity: Option<String>,
    /// Doesn't ask before replacing the secrets.
    #[arg(long, short)]
    yes: bool,
}

struct Identity {
    name: String,
    serial: String,
    created: String,
    expires: String,
    #[cfg(target_os = "macos")]
    items: Vec<core_foundation::base::CFType>,
}

impl Identity {
    fn details(&self) -> String {
        format!("{} to {}, serial {}", self.created, self.expires, self.serial)
    }
}

struct Plan {
    repos: Vec<String>,
    environment: Option<String>,
    secret: String,
}

impl Plan {
    fn new(config: &Macos, args: &Share) -> Result<Self> {
        let mut repos = if args.repos.is_empty() { &config.repos } else { &args.repos }.clone();
        repos.sort();
        repos.dedup();
        if repos.is_empty() {
            bail!("name the repositories, or set repos in [macos] in innship.toml");
        }
        for repo in &repos {
            let mut parts = repo.split('/');
            if !(parts.by_ref().take(2).filter(|part| !part.is_empty()).count() == 2 && parts.next().is_none()) || repo.starts_with('-') {
                bail!("{repo:?} isn't a repository like owner/repo");
            }
        }
        Ok(Self {
            repos,
            environment: args.env.clone().or_else(|| config.environment.clone()),
            secret: args
                .secret
                .clone()
                .or_else(|| config.certificate.clone())
                .unwrap_or_else(|| SECRET.into()),
        })
    }
}

fn password() -> Result<String> {
    let mut random = [0; 32];
    getrandom::fill(&mut random).map_err(|error| anyhow::anyhow!("no randomness: {error}"))?;
    Ok(innship_core::hex(&random))
}

fn give(store: &dyn SecretStore, secret: &str, export: &dyn Fn(&str) -> Result<Vec<u8>>) -> Result<()> {
    let password = password()?;
    let certificate = STANDARD.encode(export(&password)?);
    store.set(secret, &certificate)?;
    store
        .set(&format!("{secret}_PASSWORD"), &password)
        .context("the certificate was replaced but not its password, so signing fails there until you run this again")
}

fn pick(mut found: Vec<Identity>, wanted: Option<&str>) -> Result<Identity> {
    if let Some(wanted) = wanted {
        found.retain(|identity| identity.serial.eq_ignore_ascii_case(wanted) || identity.name.contains(wanted));
    }
    let picked = match found.len() {
        0 => match wanted {
            Some(wanted) => bail!("no valid {KIND} certificate with its private key matches {wanted:?}"),
            None => bail!("this Mac's keychain has no valid {KIND} certificate with its private key"),
        },
        1 => 0,
        _ if !prompt::interactive() => {
            let list: Vec<_> = found
                .iter()
                .map(|identity| format!("  {}, {}", identity.name, identity.details()))
                .collect();
            bail!(
                "this Mac has several certificates; pass --identity with a serial number:\n{}",
                list.join("\n")
            );
        }
        _ => {
            let details: Vec<_> = found.iter().map(Identity::details).collect();
            let options: Vec<_> = found
                .iter()
                .zip(&details)
                .map(|(identity, details)| (identity.name.as_str(), details.as_str()))
                .collect();
            innterm::prompt::choose("Which certificate?", &options)?
        }
    };
    Ok(found.swap_remove(picked))
}

pub fn share(config: &Macos, args: &Share) -> Result<()> {
    let plan = Plan::new(config, args)?;
    let identity = pick(device::find()?, args.identity.as_deref())?;
    ui::heading("Certificate");
    ui::bullet(format!("{}, {}", ui::em(&identity.name), identity.details()));
    ui::heading("Replaces");
    let mut stores = Vec::new();
    for repo in &plan.repos {
        let store = Github::new(&GithubKeys {
            repo: Some(repo.clone()),
            environment: plan.environment.clone(),
            ..Default::default()
        })?;
        ui::bullet(format!(
            "{0} and {0}_PASSWORD in the {1}",
            plan.secret,
            SecretStore::describe(&store)
        ));
        stores.push((repo, store));
    }
    if !prompt::confirm("Go ahead?", args.yes)? {
        bail!("nothing was changed");
    }
    ui::note("macOS may ask to export the key once for each repository.");
    let mut failed = Vec::new();
    for (repo, store) in stores {
        match give(&store, &plan.secret, &|password| identity.export(password)) {
            Ok(()) => ui::done(format!("shared with {}", ui::em(repo))),
            Err(error) => {
                ui::problem(format!("{repo}: {error:#}"));
                failed.push(repo.as_str());
            }
        }
    }
    if !failed.is_empty() {
        bail!("couldn't share it with {}", failed.join(", "));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
mod device {
    use std::{ptr, time::SystemTime};

    use anyhow::{Context, Result, anyhow, bail};
    use core_foundation::{array::CFArray, base::TCFType, data::CFData, string::CFString};
    use security_framework::{
        certificate::SecCertificate,
        item::{ItemClass, ItemSearchOptions, Limit, Reference, SearchResult},
        os::macos::{item::ItemSearchOptionsExt, keychain::SecKeychain},
    };
    use security_framework_sys::import_export::{SecItemExport, SecItemImportExportKeyParameters, kSecFormatPKCS12};
    use x509_parser::{parse_x509_certificate, time::ASN1Time};

    use super::{Identity, KIND};

    const NOT_FOUND: i32 = -25300;

    fn search(class: ItemClass, keychains: &[SecKeychain]) -> Result<Vec<Reference>> {
        let mut options = ItemSearchOptions::new();
        options.class(class).load_refs(true).limit(Limit::All);
        if !keychains.is_empty() {
            ItemSearchOptionsExt::keychains(&mut options, keychains);
        }
        match options.search() {
            Ok(found) => Ok(found
                .into_iter()
                .filter_map(|result| match result {
                    SearchResult::Ref(reference) => Some(reference),
                    _ => None,
                })
                .collect()),
            Err(error) if error.code() == NOT_FOUND => Ok(Vec::new()),
            Err(error) => Err(anyhow!("couldn't search the keychain: {error}")),
        }
    }

    fn day(time: &ASN1Time) -> String {
        let date = time.to_datetime().date();
        format!("{}-{:02}-{:02}", date.year(), u8::from(date.month()), date.day())
    }

    pub fn find() -> Result<Vec<Identity>> {
        find_in(&[])
    }

    /// The valid certificates, longest lasting first, each with the ones that issued it so other Macs can check it.
    pub fn find_in(keychains: &[SecKeychain]) -> Result<Vec<Identity>> {
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?.as_secs() as i64;
        let issuers: Vec<SecCertificate> = search(ItemClass::certificate(), keychains)?
            .into_iter()
            .filter_map(|reference| match reference {
                Reference::Certificate(certificate) => Some(certificate),
                _ => None,
            })
            .collect();
        let mut found = Vec::new();
        let mut seen = Vec::new();
        for reference in search(ItemClass::identity(), keychains)? {
            let Reference::Identity(identity) = reference else { continue };
            let leaf = identity.certificate()?;
            let name = leaf.subject_summary();
            let der = leaf.to_der();
            if !name.starts_with(KIND) || seen.contains(&der) {
                continue;
            }
            let (_, parsed) = parse_x509_certificate(&der).with_context(|| format!("couldn't read the certificate {name:?}"))?;
            let end = parsed.validity().not_after.timestamp();
            if end <= now {
                continue;
            }
            let mut items = vec![identity.as_CFType()];
            let mut chain = Vec::new();
            for certificate in &issuers {
                let issuer = certificate.to_der();
                if certificate.subject() == leaf.issuer() && !chain.contains(&issuer) {
                    chain.push(issuer);
                    items.push(certificate.as_CFType());
                }
            }
            let identity = Identity {
                name,
                serial: innship_core::hex(parsed.raw_serial()).to_uppercase(),
                created: day(&parsed.validity().not_before),
                expires: day(&parsed.validity().not_after),
                items,
            };
            found.push((end, identity));
            seen.push(der);
        }
        found.sort_by_key(|(end, _)| std::cmp::Reverse(*end));
        Ok(found.into_iter().map(|(_, identity)| identity).collect())
    }

    impl Identity {
        pub fn export(&self, password: &str) -> Result<Vec<u8>> {
            let items = CFArray::from_CFTypes(&self.items);
            let password = CFString::new(password);
            let params = SecItemImportExportKeyParameters {
                version: 0,
                flags: 0,
                passphrase: password.as_CFTypeRef(),
                alertTitle: ptr::null(),
                alertPrompt: ptr::null(),
                accessRef: ptr::null_mut(),
                keyUsage: ptr::null(),
                keyAttributes: ptr::null(),
            };
            let mut data = ptr::null();
            let status = unsafe { SecItemExport(items.as_CFTypeRef(), kSecFormatPKCS12, 0, &params, &mut data) };
            if status != 0 || data.is_null() {
                bail!(
                    "couldn't export the certificate: {}",
                    security_framework::base::Error::from_code(status)
                );
            }
            Ok(unsafe { CFData::wrap_under_create_rule(data) }.bytes().to_vec())
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod device {
    use anyhow::{Result, bail};

    use super::{Identity, KIND};

    pub fn find() -> Result<Vec<Identity>> {
        bail!("{KIND} certificates can only be exported on a Mac")
    }

    impl Identity {
        pub fn export(&self, _password: &str) -> Result<Vec<u8>> {
            bail!("{KIND} certificates can only be exported on a Mac")
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    #[derive(Default)]
    struct Fake(RefCell<Vec<(String, String)>>);

    impl SecretStore for Fake {
        fn set(&self, name: &str, value: &str) -> Result<()> {
            self.0.borrow_mut().push((name.into(), value.into()));
            Ok(())
        }

        fn describe(&self) -> String {
            "a test".into()
        }
    }

    fn args(repos: &[&str]) -> Share {
        Share {
            repos: repos.iter().map(|repo| repo.to_string()).collect(),
            env: None,
            secret: None,
            identity: None,
            yes: true,
        }
    }

    #[test]
    fn every_repo_gets_its_own_password() {
        let (first, second) = (Fake::default(), Fake::default());
        for store in [&first, &second] {
            give(store, "CERT", &|password| Ok(format!("sealed {password}").into_bytes())).unwrap();
        }
        let (first, second) = (first.0.into_inner(), second.0.into_inner());
        for sent in [&first, &second] {
            assert_eq!(sent[0].0, "CERT");
            assert_eq!(sent[1].0, "CERT_PASSWORD");
            assert_eq!(STANDARD.decode(&sent[0].1).unwrap(), format!("sealed {}", sent[1].1).into_bytes());
            assert_eq!(sent[1].1.len(), 64);
        }
        assert_ne!(first[1].1, second[1].1);
    }

    #[test]
    fn a_failed_export_changes_nothing() {
        let store = Fake::default();
        assert!(give(&store, "CERT", &|_| bail!("denied")).is_err());
        assert!(store.0.borrow().is_empty());
    }

    #[test]
    fn plans_from_the_config_unless_told_otherwise() {
        let config: Macos = toml::from_str("repos = [\"acme/player\", \"acme/editor\"]\nenvironment = \"release\"").unwrap();
        let plan = Plan::new(&config, &args(&[])).unwrap();
        assert_eq!(plan.repos, ["acme/editor", "acme/player"]);
        assert_eq!(plan.environment.as_deref(), Some("release"));
        assert_eq!(plan.secret, SECRET);
        let plan = Plan::new(&config, &args(&["acme/tool", "acme/tool"])).unwrap();
        assert_eq!(plan.repos, ["acme/tool"]);
        assert!(Plan::new(&Macos::default(), &args(&[])).is_err());
        for bad in ["acme", "acme/", "/tool", "a/b/c", "-x/y"] {
            assert!(Plan::new(&config, &args(&[bad])).is_err(), "{bad}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn exports_the_picked_certificate_from_a_keychain() {
        use std::process::Command;

        use security_framework::os::macos::keychain::SecKeychain;

        let dir = std::env::temp_dir().join(format!("innship-certificate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let run = |program: &str, args: &[&str]| {
            let output = Command::new(program).args(args).current_dir(&dir).output().unwrap();
            assert!(
                output.status.success(),
                "{program} {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).into_owned()
        };
        let keychain = dir.join("test.keychain-db");
        let path = keychain.to_str().unwrap();
        run("security", &["create-keychain", "-p", "test", path]);
        run("security", &["unlock-keychain", "-p", "test", path]);
        let openssl = |args: &str| {
            let args: Vec<_> = args.split('|').collect();
            run("/usr/bin/openssl", &args)
        };
        openssl("req|-x509|-newkey|rsa:2048|-nodes|-subj|/CN=Acme CA|-days|3000|-keyout|ca.key|-out|ca.pem");
        run("security", &["import", "ca.pem", "-k", path]);
        for (file, name, days) in [
            ("old", "Developer ID Application: Acme (ABCDE12345)", "30"),
            ("new", "Developer ID Application: Acme (ABCDE12345)", "300"),
            ("other", "Apple Development: Someone (ZZZZZ12345)", "3000"),
        ] {
            openssl(&format!(
                "req|-newkey|rsa:2048|-nodes|-subj|/CN={name}|-keyout|{file}.key|-out|{file}.csr"
            ));
            openssl(&format!(
                "x509|-req|-in|{file}.csr|-CA|ca.pem|-CAkey|ca.key|-CAcreateserial|-days|{days}|-out|{file}.pem"
            ));
            openssl(&format!(
                "pkcs12|-export|-inkey|{file}.key|-in|{file}.pem|-out|{file}.p12|-passout|pass:in"
            ));
            run("security", &["import", &format!("{file}.p12"), "-k", path, "-P", "in", "-A"]);
        }
        let opened = SecKeychain::open(&keychain).unwrap();
        let found = device::find_in(&[opened]).unwrap();
        assert_eq!(found.len(), 2);
        assert!(found[0].expires > found[1].expires);
        let newest = found[0].serial.to_lowercase();
        let identity = pick(found, Some(&newest)).unwrap();
        assert_eq!(identity.serial.to_lowercase(), newest);
        std::fs::write(dir.join("out.p12"), identity.export("secret").unwrap()).unwrap();
        let sent = run(
            "/usr/bin/openssl",
            &["pkcs12", "-in", "out.p12", "-passin", "pass:secret", "-nodes"],
        );
        for expected in ["new.pem", "ca.pem"] {
            let expected = std::fs::read_to_string(dir.join(expected)).unwrap();
            assert!(sent.contains(expected.trim()));
        }
        assert!(sent.contains("PRIVATE KEY"));
        assert_eq!(sent.matches("BEGIN CERTIFICATE").count(), 2);
        run("security", &["delete-keychain", path]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
