//! The list a website serves so innaticalOS knows which AppImages are its own.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use base64::{Engine, prelude::BASE64_STANDARD};
use innship_core::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};

pub const LIST: &str = "innos-apps.json";
const CONTEXT: &[u8] = b"innos-app/v1\n";

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct List {
    apps: Vec<App>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct App {
    id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    keys: Vec<String>,
    /// Each file's SHA-256, with its signatures if the app has keys.
    releases: BTreeMap<String, Vec<String>>,
}

pub fn check_id(id: &str) -> Result<()> {
    let plain = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b));
    if id.len() > 190 || id.split('.').count() < 3 || !id.split('.').all(plain) {
        bail!("{id:?} should be your domain backwards and a name, like com.acme.editor");
    }
    Ok(())
}

impl App {
    fn sign(&mut self, sha256: &str, key: &SecretKey) {
        let message = format!("{}\n{sha256}", self.id);
        let public = key.public();
        let signatures = self.releases.entry(sha256.to_owned()).or_default();
        let signed = |s: &String| {
            BASE64_STANDARD
                .decode(s)
                .is_ok_and(|s| public.verify(CONTEXT, message.as_bytes(), &s))
        };
        if !signatures.iter().any(signed) {
            signatures.push(BASE64_STANDARD.encode(key.sign(CONTEXT, message.as_bytes())));
        }
    }

    /// Whether one of the app's own keys signed this file.
    fn is_signed(&self, sha256: &str, signatures: &[String]) -> bool {
        let message = format!("{}\n{sha256}", self.id);
        self.keys.iter().filter_map(|key| PublicKey::parse(key).ok()).any(|key| {
            signatures
                .iter()
                .filter_map(|s| BASE64_STANDARD.decode(s).ok())
                .any(|s| key.verify(CONTEXT, message.as_bytes(), &s))
        })
    }
}

impl List {
    pub fn parse(bytes: Option<&[u8]>) -> Result<Self> {
        bytes.map_or_else(
            || Ok(Self::default()),
            |bytes| serde_json::from_slice(bytes).with_context(|| format!("{LIST} isn't one innship can change")),
        )
    }

    pub fn to_json(&self) -> Vec<u8> {
        let mut json = serde_json::to_vec_pretty(self).expect("lists always serialize");
        json.push(b'\n');
        json
    }

    /// Lists `files`, by SHA-256, as releases of `id`. With `only`, everything else listed for it goes away.
    pub fn add(&mut self, id: &str, files: &[String], only: bool, key: Option<&SecretKey>) -> Result<usize> {
        check_id(id)?;
        let at = match self.apps.iter().position(|app| app.id == id) {
            Some(at) => at,
            None => {
                let id = id.to_owned();
                self.apps.push(App { id, ..App::default() });
                self.apps.len() - 1
            }
        };
        let app = &mut self.apps[at];
        if only {
            app.releases.retain(|sha256, _| files.contains(sha256));
        }
        for sha256 in files {
            app.releases.entry(sha256.clone()).or_default();
            if let Some(key) = key {
                app.sign(sha256, key);
            }
        }
        if let Some(key) = key {
            let public = key.public().encode();
            if !app.keys.contains(&public) {
                app.keys.push(public);
            }
        }
        if app.keys.is_empty() {
            return Ok(app.releases.len());
        }
        let unsigned = app.releases.iter().find(|(sha256, signatures)| !app.is_signed(sha256, signatures));
        if let Some((sha256, _)) = unsigned {
            match key {
                Some(_) => bail!("the list has {sha256} without a signature; pass that file too, or take it off the list"),
                None => bail!("{id} is signed, so pass --sign"),
            }
        }
        Ok(app.releases.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "com.acme.editor";

    fn files(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| innship_core::sha256_hex(name.as_bytes())).collect()
    }

    #[test]
    fn lists_files_and_keeps_the_rest() {
        let mut list = List::default();
        list.add(ID, &files(&["1"]), false, None).unwrap();
        list.add("com.acme.player", &files(&["p"]), false, None).unwrap();
        let mut list = List::parse(Some(&list.to_json())).unwrap();
        assert_eq!(list.add(ID, &files(&["2"]), false, None).unwrap(), 2);
        assert_eq!(list.add(ID, &files(&["2", "3"]), true, None).unwrap(), 2);
        assert_eq!(list.apps[1].releases.len(), 1);
        assert!(List::parse(Some(b"<html>")).is_err());
    }

    #[test]
    fn every_file_of_a_signed_app_is_signed() {
        let (old, new) = (SecretKey::from_seed([1; 32]), SecretKey::from_seed([2; 32]));
        let mut list = List::default();
        list.add(ID, &files(&["1"]), false, None).unwrap();
        assert!(list.add(ID, &files(&["2"]), false, Some(&old)).is_err());

        let mut list = List::default();
        list.add(ID, &files(&["1"]), false, Some(&old)).unwrap();
        list.add(ID, &files(&["1"]), false, Some(&old)).unwrap();
        assert_eq!(list.apps[0].releases[&files(&["1"])[0]].len(), 1);
        assert!(list.add(ID, &files(&["2"]), false, None).is_err());
        list.add(ID, &files(&["1", "2"]), false, Some(&new)).unwrap();
        list.add(ID, &files(&["1", "2"]), false, Some(&old)).unwrap();
        assert_eq!(list.apps[0].keys.len(), 2);
        assert!(list.apps[0].releases.values().all(|signatures| signatures.len() == 2));
    }

    #[test]
    fn ids_are_a_domain_backwards() {
        assert!(check_id(ID).is_ok());
        for id in ["Editor", "com.acme", "com..Editor", "com.acme.My Editor", ""] {
            assert!(check_id(id).is_err(), "{id}");
        }
    }
}
