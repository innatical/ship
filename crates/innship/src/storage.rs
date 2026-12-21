use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle, actions::ListObjectsV2};
use ureq::Agent;

use crate::{cloudflare, config::Config};

pub const IMMUTABLE: &str = "public, max-age=31536000, immutable";
pub const POINTER: &str = "public, max-age=60";

const SIGNED_FOR: Duration = Duration::from_secs(3600);

/// Where releases are kept: an S3-compatible bucket or a local directory.
pub enum Storage {
    Dir(PathBuf),
    S3(Box<S3>),
    /// R2 through the Cloudflare API, when there are no S3 credentials but there is a Cloudflare token.
    Cloudflare(Box<cloudflare::Objects>, String),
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
        let prefix = prefix.trim_matches('/').to_owned();
        let r2 = cloudflare::r2_endpoint(&endpoint);
        if let (None, Some((account, jurisdiction))) = (Credentials::from_env(), &r2) {
            let token = cloudflare::token()
                .context("set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY to R2 credentials, or let innship use the Cloudflare API")?;
            let objects = cloudflare::Objects::new(cloudflare::api(), token, account.clone(), jurisdiction.clone(), name.to_owned());
            return Ok(Self::Cloudflare(Box::new(objects), prefix));
        }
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
            prefix,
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
            Self::Cloudflare(objects, prefix) => objects.get(&Self::object(prefix, key)),
        }
    }

    /// Streams an object to a file.
    pub fn download(&self, key: &str, to: &Path) -> Result<()> {
        match self {
            Self::Dir(dir) => fs::copy(dir.join(key), to)
                .map(drop)
                .with_context(|| format!("couldn't copy {key}")),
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
                if !response.status().is_success() {
                    bail!("getting {object} answered {}", response.status());
                }
                let mut file = File::create(to).with_context(|| format!("couldn't create {}", to.display()))?;
                std::io::copy(&mut response.body_mut().with_config().limit(u64::MAX).reader(), &mut file)?;
                Ok(())
            }
            Self::Cloudflare(objects, prefix) => objects.download(&Self::object(prefix, key), to),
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
            Self::Cloudflare(objects, prefix) => objects.put(&Self::object(prefix, key), body, content_type, cache_control),
        }
    }

    /// Removes `key`, if it's there.
    pub fn delete(&self, key: &str) -> Result<()> {
        match self {
            Self::Dir(dir) => match fs::remove_file(dir.join(key)) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error).with_context(|| format!("couldn't remove {key}")),
                _ => Ok(()),
            },
            Self::S3(s3) => {
                let S3 {
                    bucket,
                    credentials,
                    prefix,
                    agent,
                } = s3.as_ref();
                let object = Self::object(prefix, key);
                let url = bucket.delete_object(Some(credentials), &object).sign(SIGNED_FOR);
                let mut response = agent
                    .delete(url.as_str())
                    .call()
                    .with_context(|| format!("couldn't remove {object}"))?;
                match response.status().as_u16() {
                    200 | 204 | 404 => Ok(()),
                    status => bail!(
                        "removing {object} answered {status}: {}",
                        response.body_mut().read_to_string().unwrap_or_default()
                    ),
                }
            }
            Self::Cloudflare(objects, prefix) => objects.delete(&Self::object(prefix, key)),
        }
    }

    /// Every key under `under`, relative to the storage prefix.
    pub fn list(&self, under: &str) -> Result<Vec<String>> {
        Ok(self.list_dated(under)?.into_iter().map(|(key, _)| key).collect())
    }

    /// Every key under `under`, relative to the storage prefix, with when it was last written in Unix seconds. The
    /// storage sets that time itself, so whoever uploads can't backdate it.
    pub fn list_dated(&self, under: &str) -> Result<Vec<(String, Option<u64>)>> {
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
                    keys.extend(page.contents.into_iter().filter_map(|c| {
                        let modified = c.last_modified.as_deref().and_then(parse_time);
                        c.key.strip_prefix(&strip).map(|key| (key.to_owned(), modified))
                    }));
                    match page.next_continuation_token {
                        Some(next) => token = Some(next),
                        None => break,
                    }
                }
                keys.sort();
                Ok(keys)
            }
            Self::Cloudflare(objects, prefix) => {
                let strip = if prefix.is_empty() { String::new() } else { format!("{prefix}/") };
                let mut keys: Vec<(String, Option<u64>)> = objects
                    .list(&Self::object(prefix, under))?
                    .into_iter()
                    .filter_map(|(key, modified)| key.strip_prefix(&strip).map(|key| (key.to_owned(), modified)))
                    .collect();
                keys.sort();
                Ok(keys)
            }
        }
    }
}

fn walk(root: &Path, dir: &Path, keys: &mut Vec<(String, Option<u64>)>) -> Result<()> {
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
            let modified = fs::metadata(&path)?
                .modified()
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|since| since.as_secs());
            keys.push((parts.join("/"), modified));
        }
    }
    Ok(())
}

/// Unix seconds from an HTTP date like Sun, 06 Nov 1994 08:49:37 GMT.
pub fn parse_http_date(text: &str) -> Option<u64> {
    let [_, day, month, year, time, "GMT"] = text.split_whitespace().collect::<Vec<_>>()[..] else {
        return None;
    };
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let month = MONTHS.iter().position(|m| *m == month)? + 1;
    parse_time(&format!("{year}-{month:02}-{day:0>2}T{time}Z"))
}

/// Reads Unix seconds, or a UTC time like `2026-12-20`, `2026-12-20T14:30Z` or `2026-12-20T14:30:05.123Z`.
pub fn parse_time(text: &str) -> Option<u64> {
    let text = text.trim();
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        return text.parse().ok();
    }
    let text = text.strip_suffix('Z').unwrap_or(text);
    let (date, time) = text.split_once('T').unwrap_or((text, "00:00"));
    let number = |part: &str, len: usize| (part.len() == len).then(|| part.parse::<u64>().ok()).flatten();
    let mut date = date.split('-');
    let (year, month, day) = (number(date.next()?, 4)?, number(date.next()?, 2)?, number(date.next()?, 2)?);
    let time = time.split('.').next()?;
    let mut time = time.split(':');
    let (hour, minute) = (number(time.next()?, 2)?, number(time.next()?, 2)?);
    let second = time.next().map_or(Some(0), |s| number(s, 2))?;
    if date.next().is_some() || time.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    if year < 1970 || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let (y, m) = if month <= 2 { (year - 1, month + 9) } else { (year, month - 3) };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day - 1 - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

pub fn content_type(name: &str) -> &'static str {
    match name.rsplit_once('.').map(|(_, extension)| extension) {
        Some("json") => "application/json",
        Some("js" | "mjs") => "text/javascript",
        Some("wasm") => "application/wasm",
        Some("css") => "text/css",
        Some("html") => "text/html; charset=utf-8",
        Some("sh") => "text/x-shellscript",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_times() {
        assert_eq!(parse_time("1797811200"), Some(1_797_811_200));
        assert_eq!(parse_time("1970-01-01"), Some(0));
        assert_eq!(parse_time("2026-12-20"), Some(1_797_724_800));
        assert_eq!(parse_time("2026-12-20T14:30Z"), Some(1_797_724_800 + 52_200));
        assert_eq!(parse_time("2026-12-20T14:30:05.123Z"), Some(1_797_724_800 + 52_205));
        assert_eq!(parse_time("2024-02-29T00:00:00Z"), Some(1_709_164_800));
        for bad in ["", "2026-13-01", "2026-12-20T25:00Z", "20-12-2026", "2026-12-20T14", "yesterday"] {
            assert_eq!(parse_time(bad), None, "{bad}");
        }
        assert_eq!(parse_http_date("Sun, 20 Dec 2026 14:30:05 GMT"), Some(1_797_724_800 + 52_205));
        assert_eq!(parse_http_date("Sun, 20 Dec 2026 14:30:05 PST"), None);
    }
}
