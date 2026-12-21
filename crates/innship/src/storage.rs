use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle, actions::ListObjectsV2};
use ureq::Agent;

use crate::config::Config;

pub const IMMUTABLE: &str = "public, max-age=31536000, immutable";
pub const POINTER: &str = "public, max-age=60";

const SIGNED_FOR: Duration = Duration::from_secs(3600);

/// Where releases are kept: an S3-compatible bucket or a local directory.
pub enum Storage {
    Dir(PathBuf),
    S3(Box<S3>),
}

pub struct S3 {
    bucket: Bucket,
    credentials: Credentials,
    prefix: String,
    agent: Agent,
}

pub enum Body<'a> {
    Bytes(&'a [u8]),
    File(&'a Path),
}

impl Storage {
    pub fn open(url: &str, config: &Config) -> Result<Self> {
        if let Some(path) = url.strip_prefix("file://") {
            let path = match path.as_bytes() {
                [b'/', _, b':', ..] => &path[1..],
                _ => path,
            };
            return Ok(Self::Dir(PathBuf::from(path)));
        }
        let Some(rest) = url.strip_prefix("s3://") else {
            bail!("storage {url:?} should be s3://bucket/prefix or file:///dir");
        };
        let (name, prefix) = rest.split_once('/').unwrap_or((rest, ""));
        if name.is_empty() {
            bail!("storage {url:?} has no bucket");
        }
        let region = config
            .s3
            .region
            .clone()
            .or_else(|| env("AWS_REGION"))
            .or_else(|| env("AWS_DEFAULT_REGION"))
            .unwrap_or_else(|| "us-east-1".into());
        let endpoint = env("INNSHIP_S3_ENDPOINT").or_else(|| config.s3.endpoint.clone());
        let style = match (config.s3.path_style, &endpoint) {
            (Some(true), _) | (None, Some(_)) => UrlStyle::Path,
            _ => UrlStyle::VirtualHost,
        };
        let endpoint = endpoint.unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"));
        let endpoint = endpoint
            .parse()
            .with_context(|| format!("the S3 endpoint {endpoint:?} isn't a URL"))?;
        let bucket = Bucket::new(endpoint, style, name.to_owned(), region).context("the S3 bucket isn't usable")?;
        let credentials = Credentials::from_env().context("set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY for S3 storage")?;
        let agent = Agent::config_builder()
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(30)))
            .user_agent(concat!("innship/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Ok(Self::S3(Box::new(S3 {
            bucket,
            credentials,
            prefix: prefix.trim_matches('/').to_owned(),
            agent,
        })))
    }

    fn object(prefix: &str, key: &str) -> String {
        if prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{prefix}/{key}")
        }
    }

    pub fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Dir(dir) => match fs::read(dir.join(key)) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error).with_context(|| format!("couldn't read {key}")),
            },
            Self::S3(s3) => {
                let S3 {
                    bucket,
                    credentials,
                    prefix,
                    agent,
                } = s3.as_ref();
                let object = Self::object(prefix, key);
                let url = bucket.get_object(Some(credentials), &object).sign(SIGNED_FOR);
                let mut response = agent.get(url.as_str()).call().with_context(|| format!("couldn't get {object}"))?;
                match response.status().as_u16() {
                    404 => Ok(None),
                    200 => Ok(Some(response.body_mut().with_config().limit(64 << 20).read_to_vec()?)),
                    status => bail!(
                        "getting {object} answered {status}: {}",
                        response.body_mut().read_to_string().unwrap_or_default()
                    ),
                }
            }
        }
    }

    pub fn put(&self, key: &str, body: Body, content_type: &str, cache_control: &str) -> Result<()> {
        match self {
            Self::Dir(dir) => {
                let path = dir.join(key);
                fs::create_dir_all(path.parent().expect("keys have a parent"))?;
                match body {
                    Body::Bytes(bytes) => fs::write(&path, bytes),
                    Body::File(from) => fs::copy(from, &path).map(drop),
                }
                .with_context(|| format!("couldn't write {}", path.display()))
            }
            Self::S3(s3) => {
                let S3 {
                    bucket,
                    credentials,
                    prefix,
                    agent,
                } = s3.as_ref();
                let object = Self::object(prefix, key);
                let url = bucket.put_object(Some(credentials), &object).sign(SIGNED_FOR);
                let request = agent
                    .put(url.as_str())
                    .header("content-type", content_type)
                    .header("cache-control", cache_control);
                let response = match body {
                    Body::Bytes(bytes) => request.send(bytes),
                    Body::File(path) => request.send(File::open(path).with_context(|| format!("couldn't open {}", path.display()))?),
                };
                let mut response = response.with_context(|| format!("couldn't upload {object}"))?;
                if !response.status().is_success() {
                    bail!(
                        "uploading {object} answered {}: {}",
                        response.status(),
                        response.body_mut().read_to_string().unwrap_or_default()
                    );
                }
                Ok(())
            }
        }
    }

    /// Every key under `under`, relative to the storage prefix.
    pub fn list(&self, under: &str) -> Result<Vec<String>> {
        match self {
            Self::Dir(dir) => {
                let mut keys = Vec::new();
                walk(dir, &dir.join(under), &mut keys)?;
                keys.sort();
                Ok(keys)
            }
            Self::S3(s3) => {
                let S3 {
                    bucket,
                    credentials,
                    prefix,
                    agent,
                } = s3.as_ref();
                let full = Self::object(prefix, under);
                let strip = if prefix.is_empty() { String::new() } else { format!("{prefix}/") };
                let mut keys = Vec::new();
                let mut token = None;
                loop {
                    let mut action = ListObjectsV2::new(bucket, Some(credentials));
                    action.with_prefix(full.as_str());
                    if let Some(token) = &token {
                        action.with_continuation_token(String::clone(token));
                    }
                    let url = action.sign(SIGNED_FOR);
                    let mut response = agent.get(url.as_str()).call().context("couldn't list the bucket")?;
                    let text = response.body_mut().with_config().limit(64 << 20).read_to_string()?;
                    if !response.status().is_success() {
                        bail!("listing the bucket answered {}: {text}", response.status());
                    }
                    let page = ListObjectsV2::parse_response(&text).context("the bucket's listing isn't readable")?;
                    keys.extend(
                        page.contents
                            .into_iter()
                            .filter_map(|c| c.key.strip_prefix(&strip).map(str::to_owned)),
                    );
                    match page.next_continuation_token {
                        Some(next) => token = Some(next),
                        None => break,
                    }
                }
                keys.sort();
                Ok(keys)
            }
        }
    }
}

fn walk(root: &Path, dir: &Path, keys: &mut Vec<String>) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let path = entry?.path();
        if path.is_dir() {
            walk(root, &path, keys)?;
        } else if let Ok(relative) = path.strip_prefix(root) {
            let parts: Vec<_> = relative.components().map(|c| c.as_os_str().to_string_lossy()).collect();
            keys.push(parts.join("/"));
        }
    }
    Ok(())
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

pub fn content_type(name: &str) -> &'static str {
    if name.ends_with(".json") {
        "application/json"
    } else {
        "application/octet-stream"
    }
}
