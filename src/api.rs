// Blocking client for the parts of the 1Claw API a backup needs:
// vaults, secret listing, reading values (current + old versions) and PUT.
#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

pub const DEFAULT_BASE_URL: &str = "https://api.1claw.co";

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum KeyKind {
    /// personal user key (1ck_...)
    User,
    /// agent key (ocv_...)
    Agent,
}

#[derive(Clone, Debug)]
pub struct Credentials {
    pub base_url: String,
    pub kind: KeyKind,
    pub api_key: String,
}

impl Credentials {
    pub fn new(base_url: &str, key: &str) -> Self {
        let key = key.trim();
        let kind = if key.starts_with("ocv_") { KeyKind::Agent } else { KeyKind::User };
        Self { base_url: base_url.trim().to_string(), kind, api_key: key.to_string() }
    }
}

#[derive(Deserialize, Debug, Clone)]
struct TokenResponse {
    access_token: String,
    expires_in: Option<u64>,
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct Vault {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub mpc_custody: Option<String>,
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct SecretMeta {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub path: String,
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub version: i64,
    #[serde(default)]
    pub metadata: Option<Value>,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub is_disabled: Option<bool>,
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct Secret {
    #[serde(default)]
    pub path: String,
    #[serde(rename = "type", default)]
    pub kind: String,
    pub value: String,
    #[serde(default)]
    pub version: i64,
    #[serde(default)]
    pub metadata: Option<Value>,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub expires_at: Option<String>,
}

pub struct Client {
    http: reqwest::blocking::Client,
    creds: Credentials,
    token: Option<(String, Instant)>,
}

impl Client {
    pub fn new(creds: Credentials) -> Self {
        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("vault-backup/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("http client");
        Self { http, creds, token: None }
    }

    pub fn base_url(&self) -> &str {
        &self.creds.base_url
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.creds.base_url.trim_end_matches('/'), path)
    }

    pub fn login(&mut self) -> Result<(), String> {
        let endpoint = match self.creds.kind {
            KeyKind::User => "/v1/auth/api-key-token",
            KeyKind::Agent => "/v1/auth/agent-token",
        };
        let resp = self
            .http
            .post(self.url(endpoint))
            .json(&json!({ "api_key": self.creds.api_key }))
            .send()
            .map_err(|e| format!("network error: {e}"))?;
        let tok: TokenResponse = read_json(resp)?;
        // refresh a bit early, a big backup can take a while
        let ttl = tok.expires_in.unwrap_or(900).saturating_sub(30).max(30);
        self.token = Some((tok.access_token, Instant::now() + Duration::from_secs(ttl)));
        Ok(())
    }

    fn bearer(&mut self) -> Result<String, String> {
        match &self.token {
            Some((t, exp)) if Instant::now() < *exp => Ok(t.clone()),
            _ => {
                self.login()?;
                Ok(self.token.as_ref().unwrap().0.clone())
            }
        }
    }

    fn send(&mut self, method: reqwest::Method, path: &str, body: Option<&Value>) -> Result<reqwest::blocking::Response, String> {
        for attempt in 0..2 {
            let token = self.bearer()?;
            let mut req = self.http.request(method.clone(), self.url(path)).bearer_auth(token);
            if let Some(b) = body {
                req = req.json(b);
            }
            let resp = req.send().map_err(|e| format!("network error: {e}"))?;
            if resp.status() == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                self.token = None;
                continue;
            }
            return Ok(resp);
        }
        unreachable!()
    }

    fn get<T: for<'de> Deserialize<'de>>(&mut self, path: &str) -> Result<T, String> {
        let r = self.send(reqwest::Method::GET, path, None)?;
        read_json(r)
    }

    pub fn vaults(&mut self) -> Result<Vec<Vault>, String> {
        #[derive(Deserialize)]
        struct R {
            #[serde(default)]
            vaults: Vec<Vault>,
        }
        Ok(self.get::<R>("/v1/vaults")?.vaults)
    }

    pub fn create_vault(&mut self, name: &str, description: &str) -> Result<Vault, String> {
        let body = json!({ "name": name, "description": description });
        let r = self.send(reqwest::Method::POST, "/v1/vaults", Some(&body))?;
        read_json(r)
    }

    /// Newest version of every path. `latest=true` asks the server for that,
    /// and we dedupe anyway in case an older server sends one row per version.
    pub fn secrets(&mut self, vault_id: &str) -> Result<Vec<SecretMeta>, String> {
        #[derive(Deserialize)]
        struct R {
            #[serde(default)]
            secrets: Vec<SecretMeta>,
        }
        let all = self.get::<R>(&format!("/v1/vaults/{}/secrets?latest=true", enc(vault_id)))?.secrets;
        Ok(latest_only(all))
    }

    pub fn secret(&mut self, vault_id: &str, path: &str) -> Result<Secret, String> {
        self.get(&format!("/v1/vaults/{}/secrets/{}", enc(vault_id), enc_path(path)))
    }

    pub fn versions(&mut self, vault_id: &str, path: &str) -> Result<Vec<SecretMeta>, String> {
        #[derive(Deserialize)]
        struct R {
            #[serde(default)]
            versions: Vec<SecretMeta>,
        }
        let mut v = self.get::<R>(&format!("/v1/vaults/{}/secret-versions/{}", enc(vault_id), enc_path(path)))?.versions;
        v.sort_by(|a, b| b.version.cmp(&a.version));
        Ok(v)
    }

    pub fn secret_version(&mut self, vault_id: &str, path: &str, version: i64) -> Result<Secret, String> {
        self.get(&format!("/v1/vaults/{}/secret-version/{}/{}", enc(vault_id), enc_path(path), version))
    }

    pub fn put_secret(&mut self, vault_id: &str, path: &str, body: &Value) -> Result<SecretMeta, String> {
        let r = self.send(reqwest::Method::PUT, &format!("/v1/vaults/{}/secrets/{}", enc(vault_id), enc_path(path)), Some(body))?;
        read_json(r)
    }
}

pub fn latest_only(all: Vec<SecretMeta>) -> Vec<SecretMeta> {
    let mut out: Vec<SecretMeta> = vec![];
    for s in all {
        match out.iter_mut().find(|o| o.path == s.path) {
            Some(o) if o.version < s.version => *o = s,
            Some(_) => {}
            None => out.push(s),
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

fn enc(s: &str) -> String {
    urlencoding::encode(s).into_owned()
}

// paths like "db/prod/password": keep the slashes, encode each segment
fn enc_path(p: &str) -> String {
    p.split('/').map(enc).collect::<Vec<_>>().join("/")
}

fn check(resp: reqwest::blocking::Response) -> Result<reqwest::blocking::Response, String> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let text = resp.text().unwrap_or_default();
    let msg = serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|v| {
            ["detail", "title", "error", "message"]
                .iter()
                .find_map(|k| v.get(*k).and_then(|m| m.as_str().map(str::to_string)))
        })
        .unwrap_or_else(|| text.chars().take(200).collect());
    Err(format!("{} {}", status.as_u16(), msg).trim().to_string())
}

fn read_json<T: for<'de> Deserialize<'de>>(resp: reqwest::blocking::Response) -> Result<T, String> {
    check(resp)?.json::<T>().map_err(|e| format!("bad response: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_encoding_keeps_slashes() {
        assert_eq!(enc_path("db/prod pass"), "db/prod%20pass");
        assert_eq!(enc_path("a?b/c#d"), "a%3Fb/c%23d");
    }

    #[test]
    fn keeps_newest_version_per_path() {
        let raw = r#"{"secrets":[
            {"id":"1","path":"db/pw","type":"password","version":1,"created_at":"2026-01-01T00:00:00Z"},
            {"id":"2","path":"db/pw","type":"password","version":3},
            {"id":"3","path":"api/key","version":1}]}"#;
        #[derive(Deserialize)]
        struct R {
            secrets: Vec<SecretMeta>,
        }
        let r: R = serde_json::from_str(raw).unwrap();
        let l = latest_only(r.secrets);
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].path, "api/key");
        assert_eq!(l[1].version, 3);
        assert_eq!(l[1].kind, "password");
    }
}
