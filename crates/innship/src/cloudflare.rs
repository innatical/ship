//! The Cloudflare API: its token, which comes from CLOUDFLARE_API_TOKEN or from wrangler's login on this machine, and
//! R2 objects reached through it, for when there are no S3 credentials.

use std::{fs::File, path::Path, sync::OnceLock, time::Duration};

use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;
use ureq::Agent;

use crate::{keys::cli, storage::Body};

pub const TOKEN: &str = "CLOUDFLARE_API_TOKEN";
const DEFAULT_API: &str = "https://api.cloudflare.com/client/v4";
/// The largest file the Cloudflare API takes in one request.
const MAX_UPLOAD: u64 = 300 << 20;

pub fn api() -> String {
    std::env::var("INNSHIP_CLOUDFLARE_API")
        .unwrap_or_else(|_| DEFAULT_API.into())
        .trim_end_matches('/')
        .to_owned()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Env,
    Wrangler,
}

#[derive(Clone)]
pub struct Token {
    pub value: String,
    pub source: Source,
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Token").field("source", &self.source).finish_non_exhaustive()
    }
}

impl Token {
    /// Why a call the token isn't allowed to make failed, and what to do about it.
    pub fn hint(&self, permissions: &str) -> String {
        match self.source {
            Source::Env => format!("give {TOKEN} the {permissions} permissions"),
            Source::Wrangler => format!("wrangler's login can't do this; set {TOKEN} to an API token with the {permissions} permissions"),
        }
    }
}

/// CLOUDFLARE_API_TOKEN, or else the token of whoever is signed in to wrangler, which wrangler refreshes as needed.
pub fn token() -> Result<Token> {
    static TOKEN_ONCE: OnceLock<Result<Token, String>> = OnceLock::new();
    TOKEN_ONCE
        .get_or_init(|| find_token("wrangler").map_err(|error| format!("{error:#}")))
        .clone()
        .map_err(|error| anyhow!(error))
}

fn find_token(wrangler: &str) -> Result<Token> {
    if let Some(value) = std::env::var(TOKEN).ok().filter(|token| !token.trim().is_empty()) {
        return Ok(Token {
            value: value.trim().to_owned(),
            source: Source::Env,
        });
    }
    let missing = || anyhow!("sign in with `wrangler login`, or set {TOKEN} to a Cloudflare API token");
    let output = match cli::run(wrangler, &["auth", "token", "--json"], None) {
        Ok(output) => output,
        Err(error) if format!("{error:#}").contains("is it installed") => return Err(missing()),
        Err(error) => return Err(error.context(missing())),
    };
    let json: Value = serde_json::from_str(&output).context("wrangler auth token didn't answer with JSON")?;
    match (json["type"].as_str(), json["token"].as_str()) {
        (Some("oauth" | "api_token"), Some(token)) if !token.is_empty() => Ok(Token {
            value: token.to_owned(),
            source: Source::Wrangler,
        }),
        (kind, _) => bail!(
            "wrangler is signed in with {}, which innship can't use; run `wrangler login`, or set {TOKEN}",
            kind.unwrap_or("something unknown")
        ),
    }
}

/// The account and jurisdiction of an R2 S3 endpoint, such as https://<account>.eu.r2.cloudflarestorage.com.
pub fn r2_endpoint(endpoint: &str) -> Option<(String, Option<String>)> {
    let host = endpoint.split_once("://").map_or(endpoint, |(_, rest)| rest);
    let host = host.split(['/', ':']).next()?;
    let parts: Vec<&str> = host.strip_suffix(".r2.cloudflarestorage.com")?.split('.').collect();
    match parts[..] {
        [account] if !account.is_empty() => Some((account.to_owned(), None)),
        [account, jurisdiction] if !account.is_empty() => Some((account.to_owned(), Some(jurisdiction.to_owned()))),
        _ => None,
    }
}

/// An R2 bucket reached through the Cloudflare API instead of its S3 endpoint.
pub struct Objects {
    api: String,
    token: Token,
    account: String,
    jurisdiction: Option<String>,
    bucket: String,
    agent: Agent,
}

impl Objects {
    pub fn new(api: String, token: Token, account: String, jurisdiction: Option<String>, bucket: String) -> Self {
        let agent = Agent::config_builder()
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(30)))
            .user_agent(concat!("innship/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Self {
            api,
            token,
            account,
            jurisdiction,
            bucket,
            agent,
        }
    }

    fn url(&self, object: Option<&str>) -> String {
        let base = format!("{}/accounts/{}/r2/buckets/{}/objects", self.api, self.account, self.bucket);
        match object {
            Some(object) => format!("{base}/{}", encode(object)),
            None => base,
        }
    }

    fn prepare<B>(&self, request: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
        let request = request.header("authorization", format!("Bearer {}", self.token.value));
        match &self.jurisdiction {
            Some(jurisdiction) => request.header("cf-r2-jurisdiction", jurisdiction),
            None => request,
        }
    }

    fn failure(&self, what: &str, response: &mut ureq::http::Response<ureq::Body>) -> anyhow::Error {
        let status = response.status().as_u16();
        let text = response.body_mut().read_to_string().unwrap_or_default();
        let envelope: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        let messages: Vec<&str> = envelope["errors"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|error| error["message"].as_str())
            .collect();
        let detail = if messages.is_empty() {
            format!("HTTP {status}")
        } else {
            messages.join("; ")
        };
        match status {
            401 | 403 => anyhow!(
                "Cloudflare refused to {what}: {detail}; {}",
                self.token.hint("\"Workers R2 Storage: Edit\"")
            ),
            _ => anyhow!("Cloudflare couldn't {what}: {detail}"),
        }
    }

    pub fn get(&self, object: &str) -> Result<Option<Vec<u8>>> {
        let mut response = self.fetch(object)?;
        match response {
            None => Ok(None),
            Some(ref mut response) => Ok(Some(response.body_mut().with_config().limit(64 << 20).read_to_vec()?)),
        }
    }

    pub fn download(&self, object: &str, to: &Path) -> Result<()> {
        let mut response = self.fetch(object)?.with_context(|| format!("{object} isn't in the bucket"))?;
        let mut file = File::create(to).with_context(|| format!("couldn't create {}", to.display()))?;
        std::io::copy(&mut response.body_mut().with_config().limit(u64::MAX).reader(), &mut file)?;
        Ok(())
    }

    fn fetch(&self, object: &str) -> Result<Option<ureq::http::Response<ureq::Body>>> {
        let mut response = self
            .prepare(self.agent.get(self.url(Some(object))))
            .call()
            .with_context(|| format!("couldn't get {object}"))?;
        match response.status().as_u16() {
            404 => Ok(None),
            200 => Ok(Some(response)),
            _ => Err(self.failure(&format!("get {object}"), &mut response)),
        }
    }

    pub fn put(&self, object: &str, body: Body, content_type: &str, cache_control: &str) -> Result<()> {
        let request = self
            .prepare(self.agent.put(self.url(Some(object))))
            .header("content-type", content_type)
            .header("cache-control", cache_control);
        let response = match body {
            Body::Bytes(bytes) => request.send(bytes),
            Body::File(path) => {
                let file = File::open(path).with_context(|| format!("couldn't open {}", path.display()))?;
                let size = file.metadata()?.len();
                if size > MAX_UPLOAD {
                    bail!(
                        "{} is over 300 MiB, more than the Cloudflare API takes; set AWS_ACCESS_KEY_ID and \
                         AWS_SECRET_ACCESS_KEY to R2 credentials to upload it through the S3 endpoint",
                        path.display()
                    );
                }
                request.header("content-length", size.to_string()).send(file)
            }
        };
        let mut response = response.with_context(|| format!("couldn't upload {object}"))?;
        if !response.status().is_success() {
            return Err(self.failure(&format!("upload {object}"), &mut response));
        }
        Ok(())
    }

    pub fn delete(&self, object: &str) -> Result<()> {
        let mut response = self
            .prepare(self.agent.delete(self.url(Some(object))))
            .call()
            .with_context(|| format!("couldn't remove {object}"))?;
        match response.status().as_u16() {
            200 | 204 | 404 => Ok(()),
            _ => Err(self.failure(&format!("remove {object}"), &mut response)),
        }
    }

    /// Every object under `prefix`, with when it was last written.
    pub fn list(&self, prefix: &str) -> Result<Vec<(String, Option<u64>)>> {
        let mut objects = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut request = self
                .prepare(self.agent.get(self.url(None)))
                .query("prefix", prefix)
                .query("per_page", "1000");
            if let Some(cursor) = &cursor {
                request = request.query("cursor", cursor);
            }
            let mut response = request.call().context("couldn't list the bucket")?;
            if !response.status().is_success() {
                return Err(self.failure("list the bucket", &mut response));
            }
            let page: Value = serde_json::from_str(&response.body_mut().with_config().limit(64 << 20).read_to_string()?)
                .context("the bucket's listing isn't readable")?;
            for object in page["result"].as_array().into_iter().flatten() {
                if let Some(key) = object["key"].as_str() {
                    let modified = object["last_modified"].as_str().and_then(crate::storage::parse_time);
                    objects.push((key.to_owned(), modified));
                }
            }
            let info = &page["result_info"];
            match (info["is_truncated"].as_bool(), info["cursor"].as_str()) {
                (Some(true), Some(next)) if !next.is_empty() => cursor = Some(next.to_owned()),
                _ => break,
            }
        }
        Ok(objects)
    }
}

/// Escapes an object key for a URL path, keeping its slashes.
fn encode(key: &str) -> String {
    key.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => (byte as char).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        sync::{Arc, Mutex},
    };

    use super::*;

    type Log = Arc<Mutex<Vec<String>>>;

    /// A server that answers each request in turn and records its request line, interesting headers and body.
    fn serve(responses: Vec<(u16, &'static str)>) -> (String, Log) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let log = Log::default();
        let recorded = log.clone();
        std::thread::spawn(move || {
            for (stream, (status, body)) in listener.incoming().flatten().zip(responses) {
                let mut reader = BufReader::new(&stream);
                let mut request = String::new();
                reader.read_line(&mut request).unwrap();
                let mut length = 0;
                loop {
                    let mut header = String::new();
                    if reader.read_line(&mut header).unwrap() == 0 || header.trim().is_empty() {
                        break;
                    }
                    let lower = header.to_ascii_lowercase();
                    if let Some(value) = lower.strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                    if ["authorization:", "cf-r2-jurisdiction:", "content-type:", "cache-control:"]
                        .iter()
                        .any(|name| lower.starts_with(name))
                    {
                        request.push_str(header.trim_end());
                        request.push('\n');
                    }
                }
                let mut body_in = vec![0; length];
                reader.read_exact(&mut body_in).unwrap();
                request.push_str(&String::from_utf8_lossy(&body_in));
                recorded.lock().unwrap().push(request);
                let mut stream = &stream;
                write!(
                    stream,
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        (format!("http://{address}/client/v4"), log)
    }

    fn objects(api: String, jurisdiction: Option<&str>) -> Objects {
        let token = Token {
            value: "tok".into(),
            source: Source::Wrangler,
        };
        Objects::new(api, token, "acct".into(), jurisdiction.map(str::to_owned), "releases".into())
    }

    #[test]
    fn reads_the_account_from_r2_endpoints() {
        assert_eq!(
            r2_endpoint("https://abc123.r2.cloudflarestorage.com"),
            Some(("abc123".into(), None))
        );
        assert_eq!(
            r2_endpoint("https://abc123.eu.r2.cloudflarestorage.com/"),
            Some(("abc123".into(), Some("eu".into())))
        );
        assert_eq!(r2_endpoint("https://s3.us-east-1.amazonaws.com"), None);
        assert_eq!(r2_endpoint("https://r2.cloudflarestorage.com"), None);
    }

    #[test]
    fn gets_puts_lists_and_deletes_objects() {
        let (api, log) = serve(vec![
            (200, "hello"),
            (
                404,
                r#"{"success":false,"errors":[{"code":10007,"message":"The specified key does not exist."}]}"#,
            ),
            (200, r#"{"success":true,"result":{}}"#),
            (
                200,
                r#"{"success":true,"result":[{"key":"app/a","last_modified":"2026-12-21T02:29:44.491Z"}],"result_info":{"is_truncated":true,"cursor":"next"}}"#,
            ),
            (
                200,
                r#"{"success":true,"result":[{"key":"app/b"}],"result_info":{"is_truncated":false}}"#,
            ),
            (204, ""),
            (
                403,
                r#"{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}"#,
            ),
        ]);
        let objects = objects(api, Some("eu"));
        assert_eq!(objects.get("app/a b.json").unwrap().as_deref(), Some(&b"hello"[..]));
        assert_eq!(objects.get("app/missing").unwrap(), None);
        objects
            .put("app/index.json", Body::Bytes(b"{}"), "application/json", "public, max-age=60")
            .unwrap();
        let listed = objects.list("app/").unwrap();
        assert_eq!(listed, [("app/a".into(), Some(1_797_820_184)), ("app/b".into(), None)]);
        objects.delete("app/drafts/1.json").unwrap();
        let refused = format!("{:#}", objects.get("app/a").unwrap_err());
        assert!(
            refused.contains("Authentication error") && refused.contains("wrangler's login can't"),
            "{refused}"
        );

        let log = log.lock().unwrap();
        assert!(log[0].starts_with("GET /client/v4/accounts/acct/r2/buckets/releases/objects/app/a%20b.json "));
        assert!(log[0].contains("authorization: Bearer tok") && log[0].contains("cf-r2-jurisdiction: eu"));
        assert!(log[2].starts_with("PUT /client/v4/accounts/acct/r2/buckets/releases/objects/app/index.json "));
        assert!(log[2].contains("content-type: application/json") && log[2].contains("cache-control: public, max-age=60"));
        assert!(log[2].ends_with("{}"));
        assert!(log[3].starts_with("GET /client/v4/accounts/acct/r2/buckets/releases/objects?prefix=app%2F&per_page=1000 "));
        assert!(log[4].contains("&cursor=next "));
        assert!(log[5].starts_with("DELETE /client/v4/accounts/acct/r2/buckets/releases/objects/app/drafts/1.json "));
    }

    #[cfg(unix)]
    #[test]
    fn takes_the_token_from_wrangler() {
        let dir = std::env::temp_dir().join(format!("innship-wrangler-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let wrangler = dir.join("wrangler");
        let stub = |body: &str| cli::write_stub(&wrangler, &format!("#!/bin/sh\n{body}\n"));
        let path = wrangler.to_str().unwrap();
        if std::env::var_os(TOKEN).is_none() {
            stub(r#"test "$*" = "auth token --json" && echo '{"type":"oauth","token":"from-wrangler"}'"#);
            let token = find_token(path).unwrap();
            assert_eq!((token.value.as_str(), token.source), ("from-wrangler", Source::Wrangler));
            stub(r#"echo '{"type":"global_api_key","key":"k","email":"e"}'"#);
            assert!(find_token(path).unwrap_err().to_string().contains("global_api_key"));
            stub("echo 'Not logged in' >&2; exit 1");
            assert!(format!("{:#}", find_token(path).unwrap_err()).contains("wrangler login"));
            assert!(format!("{:#}", find_token("/nonexistent/wrangler").unwrap_err()).contains("wrangler login"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
