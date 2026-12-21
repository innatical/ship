//! Cloudflare R2: account API tokens scoped to the bucket, and a bucket lock rule on keys/. Uses the Cloudflare API.

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use ureq::Agent;

use super::{CredentialIssuer, Credentials, Lock, Project, R2Keys};
use crate::cloudflare::{self, Token};

const PERMISSIONS: &str = "\"Account API Tokens: Edit\" and \"Workers R2 Storage: Edit\"";
const OBJECT_WRITE: &str = "Workers R2 Storage Bucket Item Write";
const BUCKET_SCOPE: &str = "com.cloudflare.edge.r2.bucket";
const PER_PAGE: u64 = 50;

pub struct R2 {
    api: String,
    token: Token,
    account: String,
    jurisdiction: String,
    bucket: String,
    project: Project,
    agent: Agent,
}

enum Method {
    Get,
    Post(Value),
    Put(Value),
    Delete,
}

impl R2 {
    pub fn new(keys: &R2Keys, project: &Project) -> Result<Self> {
        let token =
            cloudflare::token().with_context(|| format!("innship needs a Cloudflare API token with the {PERMISSIONS} permissions"))?;
        Self::with(cloudflare::api(), token, keys, project)
    }

    fn with(api: String, token: Token, keys: &R2Keys, project: &Project) -> Result<Self> {
        let Some(account) = keys.account_id.clone().filter(|id| !id.is_empty()) else {
            bail!("set account_id in [keys.r2] to the Cloudflare account id that owns the bucket");
        };
        let agent = Agent::config_builder()
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(30)))
            .timeout_global(Some(Duration::from_secs(120)))
            .user_agent(concat!("innship/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Ok(Self {
            api: api.trim_end_matches('/').to_owned(),
            token,
            account,
            jurisdiction: keys.jurisdiction.clone().unwrap_or_else(|| "default".into()),
            bucket: project.bucket()?.to_owned(),
            project: project.clone(),
            agent,
        })
    }

    fn call(&self, method: Method, path: &str, what: &str) -> Result<Value> {
        let url = format!("{}/accounts/{}/{path}", self.api, self.account);
        let mut response = match method {
            Method::Get => self.prepare(self.agent.get(&url), path).call(),
            Method::Delete => self.prepare(self.agent.delete(&url), path).call(),
            Method::Post(body) => self
                .prepare(self.agent.post(&url), path)
                .header("content-type", "application/json")
                .send(body.to_string()),
            Method::Put(body) => self
                .prepare(self.agent.put(&url), path)
                .header("content-type", "application/json")
                .send(body.to_string()),
        }
        .with_context(|| format!("couldn't reach the Cloudflare API to {what}"))?;
        let status = response.status().as_u16();
        let text = response.body_mut().read_to_string().unwrap_or_default();
        let envelope: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if (200..300).contains(&status) && envelope["success"].as_bool() == Some(true) {
            return Ok(envelope["result"].clone());
        }
        let messages: Vec<String> = envelope["errors"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|error| match (error["code"].as_u64(), error["message"].as_str()) {
                (Some(code), Some(message)) => format!("{message} ({code})"),
                (None, Some(message)) => message.to_owned(),
                _ => error.to_string(),
            })
            .collect();
        let detail = if messages.is_empty() {
            format!("HTTP {status}")
        } else {
            messages.join("; ")
        };
        if matches!(status, 401 | 403) {
            bail!("Cloudflare couldn't {what}: {detail}; {}", self.token.hint(PERMISSIONS));
        }
        bail!("Cloudflare couldn't {what}: {detail}")
    }

    fn prepare<B>(&self, request: ureq::RequestBuilder<B>, path: &str) -> ureq::RequestBuilder<B> {
        let request = request.header("authorization", format!("Bearer {}", self.token.value));
        if path.starts_with("r2/") && self.jurisdiction != "default" {
            request.header("cf-r2-jurisdiction", &self.jurisdiction)
        } else {
            request
        }
    }

    fn permission_group(&self) -> Result<String> {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("name", OBJECT_WRITE)
            .finish();
        let groups = self.call(
            Method::Get,
            &format!("tokens/permission_groups?{query}"),
            "list API token permission groups",
        )?;
        groups
            .as_array()
            .into_iter()
            .flatten()
            .find(|group| {
                group["name"].as_str() == Some(OBJECT_WRITE)
                    && group["scopes"]
                        .as_array()
                        .is_none_or(|scopes| scopes.iter().any(|scope| scope.as_str() == Some(BUCKET_SCOPE)))
            })
            .and_then(|group| group["id"].as_str())
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("Cloudflare has no {OBJECT_WRITE:?} permission group for account API tokens"))
    }

    fn tokens(&self) -> Result<Vec<(String, String)>> {
        let mut tokens = Vec::new();
        for page in 1.. {
            let result = self.call(
                Method::Get,
                &format!("tokens?page={page}&per_page={PER_PAGE}"),
                "list account API tokens",
            )?;
            let batch = result.as_array().cloned().unwrap_or_default();
            let count = batch.len() as u64;
            tokens.extend(
                batch
                    .iter()
                    .filter_map(|token| Some((token["id"].as_str()?.to_owned(), token["name"].as_str()?.to_owned()))),
            );
            if count < PER_PAGE {
                break;
            }
        }
        Ok(tokens)
    }

    fn rules(&self) -> Result<Vec<Value>> {
        let result = self.call(
            Method::Get,
            &self.lock_path(),
            &format!("read the bucket lock rules of {}", self.bucket),
        )?;
        Ok(result["rules"].as_array().cloned().unwrap_or_default())
    }

    fn lock_path(&self) -> String {
        format!("r2/buckets/{}/lock", self.bucket)
    }

    /// Each project's rule has its own id, so projects sharing a bucket keep each other's.
    fn rule_id(&self) -> String {
        format!("innship-keys-{}", self.project.name)
    }

    fn protects(&self, rule: &Value) -> bool {
        rule["enabled"].as_bool() == Some(true)
            && rule["condition"]["type"].as_str() == Some("Indefinite")
            && self.project.keys_prefix().starts_with(rule["prefix"].as_str().unwrap_or_default())
    }
}

impl CredentialIssuer for R2 {
    fn issue(&self, label: &str) -> Result<Credentials> {
        let group = self.permission_group()?;
        let resource = format!("{BUCKET_SCOPE}.{}_{}_{}", self.account, self.jurisdiction, self.bucket);
        let body = json!({
            "name": label,
            "policies": [{
                "effect": "allow",
                "permission_groups": [{"id": group}],
                "resources": {resource: "*"},
            }],
        });
        let token = self.call(Method::Post(body), "tokens", &format!("create the API token {label:?}"))?;
        let (Some(id), Some(value)) = (token["id"].as_str(), token["value"].as_str()) else {
            bail!("Cloudflare made the API token {label:?} but didn't return its id and value; delete it in the dashboard and try again");
        };
        Ok(Credentials {
            access_key_id: id.to_owned(),
            secret_access_key: innship_core::sha256_hex(value.as_bytes()),
        })
    }

    fn revoke_others(&self, keep: &Credentials) -> Result<Vec<String>> {
        let prefix = self.project.credential_prefix();
        let mut revoked = Vec::new();
        for (id, name) in self.tokens()? {
            if name.starts_with(&prefix) && id != keep.access_key_id {
                self.call(Method::Delete, &format!("tokens/{id}"), &format!("delete the API token {name:?}"))?;
                revoked.push(name);
            }
        }
        Ok(revoked)
    }

    fn describe(&self) -> String {
        format!("Cloudflare API tokens scoped to the R2 bucket {}", self.bucket)
    }
}

impl Lock for R2 {
    fn ensure(&self) -> Result<()> {
        let mut rules = self.rules()?;
        if rules.iter().any(|rule| self.protects(rule)) {
            return Ok(());
        }
        let id = self.rule_id();
        rules.retain(|rule| rule["id"].as_str() != Some(id.as_str()));
        rules.push(json!({
            "id": id,
            "enabled": true,
            "prefix": self.project.keys_prefix(),
            "condition": {"type": "Indefinite"},
        }));
        self.call(
            Method::Put(json!({ "rules": rules })),
            &self.lock_path(),
            &format!("set the bucket lock rules of {}", self.bucket),
        )?;
        Ok(())
    }

    fn check(&self) -> Result<bool> {
        Ok(self.rules()?.iter().any(|rule| self.protects(rule)))
    }

    fn describe(&self) -> String {
        format!("an R2 bucket lock on {}/{}", self.bucket, self.project.keys_prefix())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        path::PathBuf,
        sync::{Arc, Mutex},
    };

    use super::*;

    type Log = Arc<Mutex<Vec<String>>>;

    fn serve(responses: Vec<(u16, Value)>) -> (String, Log) {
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
                    if lower.starts_with("authorization:") || lower.starts_with("cf-r2-jurisdiction:") {
                        request.push_str(header.trim_end());
                        request.push('\n');
                    }
                }
                let mut body_in = vec![0; length];
                reader.read_exact(&mut body_in).unwrap();
                request.push_str(&String::from_utf8(body_in).unwrap());
                recorded.lock().unwrap().push(request);
                let body = body.to_string();
                let mut stream = &stream;
                write!(
                    stream,
                    "HTTP/1.1 {status} OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        (format!("http://{address}/client/v4"), log)
    }

    fn r2(api: String, jurisdiction: Option<&str>) -> R2 {
        let project = Project {
            name: "example".into(),
            bucket: Some("releases".into()),
            prefix: "app".into(),
            dir: PathBuf::new(),
        };
        let keys = R2Keys {
            account_id: Some("acct".into()),
            jurisdiction: jurisdiction.map(str::to_owned),
        };
        let token = Token {
            value: "tok".into(),
            source: cloudflare::Source::Env,
        };
        R2::with(api, token, &keys, &project).unwrap()
    }

    fn ok(result: Value) -> (u16, Value) {
        (200, json!({"success": true, "errors": [], "messages": [], "result": result}))
    }

    #[test]
    fn issues_bucket_scoped_tokens() {
        let (api, log) = serve(vec![
            ok(
                json!([{"id": "other", "name": "Workers R2 Storage Bucket Item Write", "scopes": ["com.cloudflare.api.account"]},
                      {"id": "group", "name": "Workers R2 Storage Bucket Item Write", "scopes": ["com.cloudflare.edge.r2.bucket"]}]),
            ),
            ok(json!({"id": "token-id", "value": "token-value"})),
        ]);
        let credentials = r2(api, Some("eu")).issue("innship example 2026-12-21").unwrap();
        assert_eq!(credentials.access_key_id, "token-id");
        assert_eq!(credentials.secret_access_key, innship_core::sha256_hex(b"token-value"));

        let log = log.lock().unwrap();
        assert!(log[0].starts_with("GET /client/v4/accounts/acct/tokens/permission_groups?name=Workers+R2+Storage+Bucket+Item+Write "));
        assert!(log[0].contains("authorization: Bearer tok"));
        assert!(!log[0].contains("cf-r2-jurisdiction"));
        assert!(log[1].starts_with("POST /client/v4/accounts/acct/tokens "));
        let body: Value = serde_json::from_str(&log[1][log[1].find('{').unwrap()..]).unwrap();
        assert_eq!(
            body,
            json!({"name": "innship example 2026-12-21", "policies": [{
                "effect": "allow",
                "permission_groups": [{"id": "group"}],
                "resources": {"com.cloudflare.edge.r2.bucket.acct_eu_releases": "*"},
            }]})
        );
    }

    #[test]
    fn revokes_every_other_innship_token_across_pages() {
        let first: Vec<Value> = (0..50)
            .map(|i| json!({"id": format!("id{i}"), "name": format!("someone else {i}")}))
            .collect();
        let (api, log) = serve(vec![
            ok(Value::Array(first)),
            ok(
                json!([{"id": "keep", "name": "innship example new"}, {"id": "old", "name": "innship example old"},
                      {"id": "near", "name": "innship example-two old"}]),
            ),
            ok(json!({"id": "old"})),
        ]);
        let keep = Credentials {
            access_key_id: "keep".into(),
            secret_access_key: String::new(),
        };
        assert_eq!(r2(api, None).revoke_others(&keep).unwrap(), ["innship example old"]);
        let log = log.lock().unwrap();
        assert!(log[0].starts_with("GET /client/v4/accounts/acct/tokens?page=1&per_page=50 "));
        assert!(log[1].starts_with("GET /client/v4/accounts/acct/tokens?page=2&per_page=50 "));
        assert!(log[2].starts_with("DELETE /client/v4/accounts/acct/tokens/old "));
        assert_eq!(log.len(), 3);
    }

    #[test]
    fn adds_the_lock_rule_and_keeps_the_others() {
        let existing = json!({"id": "logs", "enabled": true, "prefix": "logs/", "condition": {"type": "Age", "maxAgeSeconds": 60}});
        let (api, log) = serve(vec![
            ok(
                json!({"rules": [existing.clone(), {"id": "innship-keys-example", "enabled": false, "prefix": "app/keys/", "condition": {"type": "Indefinite"}}]}),
            ),
            ok(json!({})),
        ]);
        r2(api, Some("eu")).ensure().unwrap();
        let log = log.lock().unwrap();
        assert!(log[0].starts_with("GET /client/v4/accounts/acct/r2/buckets/releases/lock "));
        assert!(log[0].contains("cf-r2-jurisdiction: eu"));
        assert!(log[1].starts_with("PUT /client/v4/accounts/acct/r2/buckets/releases/lock "));
        let body: Value = serde_json::from_str(&log[1][log[1].find("{\"").unwrap()..]).unwrap();
        assert_eq!(
            body,
            json!({"rules": [existing, {"id": "innship-keys-example", "enabled": true, "prefix": "app/keys/", "condition": {"type": "Indefinite"}}]})
        );
    }

    #[test]
    fn checks_the_lock_and_reports_cloudflare_errors() {
        let (api, _) = serve(vec![
            ok(json!({"rules": [{"id": "all", "enabled": true, "prefix": "", "condition": {"type": "Indefinite"}}]})),
            ok(json!({"rules": [{"id": "x", "enabled": true, "prefix": "app/keys/", "condition": {"type": "Age", "maxAgeSeconds": 5}}]})),
            ok(json!({})),
            (
                403,
                json!({"success": false, "errors": [{"code": 10000, "message": "Authentication error"}], "result": null}),
            ),
        ]);
        let r2 = r2(api, None);
        assert!(r2.check().unwrap());
        assert!(!r2.check().unwrap());
        assert!(!r2.check().unwrap());
        let error = r2.check().unwrap_err().to_string();
        assert!(error.contains("Authentication error (10000)"), "{error}");
        assert_eq!(Lock::describe(&r2), "an R2 bucket lock on releases/app/keys/");
    }
}
