//! Automatic Cloudflare setup: R2 bucket for backups, tunnel, DNS record and
//! Cloudflare Access with a Service Token.
//!
//! It authenticates with an API token that the wizard itself helps create
//! (see [`token_template_url`]), so the user doesn't need one beforehand.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::model::BackupConfig;

pub const DEFAULT_API: &str = "https://api.cloudflare.com/client/v4";
pub const DEFAULT_BUCKET: &str = "brevikey-backups";
pub const DEFAULT_PORT: u16 = 7878;

/// Permissions the token requests. The dashboard ignores unknown keys, which
/// is why they are checked one by one afterwards in [`CfApi::preflight`].
const TOKEN_PERMISSIONS: &[(&str, &str)] = &[
    ("account_settings", "read"),
    ("workers_r2", "edit"),
    ("argotunnel", "edit"),
    ("teams", "edit"),
    ("access", "edit"),
    ("zone", "read"),
    ("dns", "edit"),
];

/// State of the Cloudflare setup, stored encrypted in the vault.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudSetup {
    pub account_id: String,
    pub zone_id: String,
    pub hostname: String,
    pub tunnel_id: String,
    pub tunnel_token: String,
    pub access_app_id: Option<String>,
    pub service_token_id: Option<String>,
    pub cf_access_client_id: Option<String>,
    pub cf_access_client_secret: Option<String>,
    /// Local port the tunnel points to (the one `brevikey serve` uses).
    #[serde(default = "default_port")]
    pub local_port: u16,
}

fn default_port() -> u16 {
    7878
}

impl std::fmt::Debug for CloudSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudSetup")
            .field("account_id", &self.account_id)
            .field("hostname", &self.hostname)
            .field("tunnel_id", &self.tunnel_id)
            .field("access", &self.access_app_id.is_some())
            .finish_non_exhaustive()
    }
}

impl CloudSetup {
    pub fn public_url(&self) -> String {
        format!("https://{}", self.hostname)
    }

    /// Access Service Token credentials (id, secret), if configured.
    pub fn cf_access(&self) -> Option<(String, String)> {
        self.cf_access_client_id
            .clone()
            .zip(self.cf_access_client_secret.clone())
    }
}

/// URL that opens the Cloudflare dashboard with a pre-filled token.
pub fn token_template_url() -> String {
    let perms: Vec<Value> = TOKEN_PERMISSIONS
        .iter()
        .map(|(k, t)| json!({"key": k, "type": t}))
        .collect();
    let mut u =
        url::Url::parse("https://dash.cloudflare.com/profile/api-tokens").expect("fixed url");
    u.query_pairs_mut()
        .append_pair("permissionGroupKeys", &Value::Array(perms).to_string())
        .append_pair("accountId", "*")
        .append_pair("zoneId", "all")
        .append_pair("name", "BreviKey");
    u.to_string()
}

/// R2 S3 credentials derived from an API token: the token's id and the
/// SHA-256 of its value.
pub fn r2_credentials_from_token(token_id: &str, token_value: &str) -> (String, String) {
    let h = Sha256::digest(token_value.trim().as_bytes());
    (
        token_id.to_string(),
        h.iter().map(|b| format!("{b:02x}")).collect(),
    )
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Named {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Zone {
    pub id: String,
    pub name: String,
    pub account_id: String,
}

/// Wizard options.
#[derive(Debug, Clone)]
pub struct SetupOptions {
    pub account_id: String,
    pub zone: Zone,
    /// Full name, e.g. `keys.mydomain.com`.
    pub hostname: String,
    pub bucket: String,
    /// Local port of `brevikey serve`.
    pub local_port: u16,
    /// Protect with Cloudflare Access (Service Token).
    pub access: bool,
}

pub struct SetupResult {
    pub cloud: CloudSetup,
    pub backup: Option<BackupConfig>,
}

pub struct CfApi {
    base: String,
    token: String,
    agent: ureq::Agent,
}

/// Turns a 403 into a message saying which permission is missing. The preflight
/// check can only read, so a missing write permission shows up here.
fn need(perm: &'static str) -> impl FnOnce(Error) -> Error {
    move |e| {
        match e {
        Error::CloudApi { status: 403, .. } => Error::Cloud(format!(
            "the token is missing the \"{perm}\" permission (Cloudflare returned 403). Edit it at \
             dash.cloudflare.com/profile/api-tokens and run the wizard again: whatever was already created is reused."
        )),
        e => e,
    }
    }
}

fn api_err(e: impl std::fmt::Display) -> Error {
    Error::Cloud(e.to_string())
}

impl CfApi {
    pub fn new(token: &str) -> Self {
        let base = std::env::var("BREVIKEY_CF_API").unwrap_or_else(|_| DEFAULT_API.to_string());
        Self::with_base(token, &base)
    }

    pub fn with_base(token: &str, base: &str) -> Self {
        let agent = crate::http_agent(Duration::from_secs(60), false);
        Self {
            base: base.trim_end_matches('/').to_string(),
            token: token.trim().to_string(),
            agent,
        }
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        let url = format!("{}{}", self.base, path);
        let auth = format!("Bearer {}", self.token);
        let resp = match (method, body) {
            ("GET", _) => self.agent.get(&url).header("Authorization", &auth).call(),
            ("DELETE", _) => self
                .agent
                .delete(&url)
                .header("Authorization", &auth)
                .call(),
            (m, b) => {
                let b = b.unwrap_or_else(|| json!({}));
                let req = match m {
                    "POST" => self.agent.post(&url),
                    "PUT" => self.agent.put(&url),
                    "PATCH" => self.agent.patch(&url),
                    _ => return Err(api_err(format!("method {m}"))),
                };
                req.header("Authorization", &auth)
                    .header("Content-Type", "application/json")
                    .send(b.to_string().as_bytes())
            }
        }
        .map_err(api_err)?;
        let status = resp.status().as_u16();
        let mut resp = resp;
        let text = resp.body_mut().read_to_string().map_err(api_err)?;
        let v: Value = serde_json::from_str(&text).map_err(|_| {
            api_err(format!(
                "{method} {path}: HTTP {status}: {}",
                text.chars().take(200).collect::<String>()
            ))
        })?;
        if v.get("success").and_then(Value::as_bool) == Some(false) || status >= 400 {
            let errs = v
                .get("errors")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .map(|e| {
                            let msg = e["message"]
                                .as_str()
                                .or_else(|| e["error"].as_str())
                                .unwrap_or("?");
                            format!("{msg} ({})", e["code"])
                        })
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .unwrap_or_default();
            return Err(Error::CloudApi {
                status,
                path: path.to_string(),
                message: errs,
            });
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }

    fn list<T: for<'de> Deserialize<'de>>(&self, path: &str) -> Result<Vec<T>> {
        let v = self.call("GET", path, None)?;
        serde_json::from_value(v).map_err(api_err)
    }

    /// Verifies the token and returns its id.
    pub fn verify(&self) -> Result<String> {
        let v = self.call("GET", "/user/tokens/verify", None)?;
        v.get("id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| api_err("token has no id"))
    }

    pub fn accounts(&self) -> Result<Vec<Named>> {
        self.list("/accounts?per_page=50")
    }

    pub fn zones(&self) -> Result<Vec<Zone>> {
        let v = self.call("GET", "/zones?per_page=50&status=active", None)?;
        let arr = v.as_array().cloned().unwrap_or_default();
        Ok(arr
            .into_iter()
            .filter_map(|z| {
                Some(Zone {
                    id: z.get("id")?.as_str()?.to_string(),
                    name: z.get("name")?.as_str()?.to_string(),
                    account_id: z.pointer("/account/id")?.as_str()?.to_string(),
                })
            })
            .collect())
    }

    /// Checks that the token has every required permission. Returns the list
    /// of missing permissions (worded as in the Cloudflare dashboard).
    pub fn preflight(&self, account_id: &str, zone_id: &str) -> Vec<&'static str> {
        let checks: [(&str, String); 5] = [
            (
                "Account · Workers R2 Storage · Edit",
                format!("/accounts/{account_id}/r2/buckets"),
            ),
            (
                "Account · Cloudflare Tunnel · Edit",
                format!("/accounts/{account_id}/cfd_tunnel?per_page=1"),
            ),
            (
                "Account · Access: Service Tokens · Edit",
                format!("/accounts/{account_id}/access/service_tokens"),
            ),
            (
                "Account · Access: Apps and Policies · Edit",
                format!("/accounts/{account_id}/access/apps"),
            ),
            (
                "Zone · DNS · Edit",
                format!("/zones/{zone_id}/dns_records?per_page=1"),
            ),
        ];
        checks
            .into_iter()
            .filter(|(_, p)| {
                matches!(
                    self.call("GET", p, None),
                    Err(Error::CloudApi {
                        status: 401 | 403,
                        ..
                    })
                )
            })
            .map(|(n, _)| n)
            .collect()
    }

    pub fn ensure_bucket(&self, account_id: &str, name: &str) -> Result<()> {
        match self.call(
            "POST",
            &format!("/accounts/{account_id}/r2/buckets"),
            Some(json!({"name": name})),
        ) {
            Ok(_) => Ok(()),
            Err(Error::CloudApi { status: 409, .. }) => Ok(()),
            Err(Error::CloudApi { message, .. })
                if message.contains("already exists") || message.contains("10004") =>
            {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Creates (or reuses) a Cloudflare-managed tunnel. Returns (id, token).
    pub fn ensure_tunnel(&self, account_id: &str, name: &str) -> Result<(String, String)> {
        let existing: Vec<Value> = self.list(&format!(
            "/accounts/{account_id}/cfd_tunnel?is_deleted=false&name={}",
            urlencode(name)
        ))?;
        let id = match existing
            .iter()
            .find(|t| t["name"] == name)
            .and_then(|t| t["id"].as_str())
        {
            Some(id) => id.to_string(),
            None => {
                let v = self.call(
                    "POST",
                    &format!("/accounts/{account_id}/cfd_tunnel"),
                    Some(json!({"name": name, "config_src": "cloudflare"})),
                )?;
                let id = v["id"]
                    .as_str()
                    .ok_or_else(|| api_err("tunnel has no id"))?
                    .to_string();
                if let Some(t) = v["token"].as_str() {
                    return Ok((id, t.to_string()));
                }
                id
            }
        };
        let tok = self.call(
            "GET",
            &format!("/accounts/{account_id}/cfd_tunnel/{id}/token"),
            None,
        )?;
        let tok = tok
            .as_str()
            .ok_or_else(|| api_err("empty tunnel token"))?
            .to_string();
        Ok((id, tok))
    }

    pub fn configure_tunnel(
        &self,
        account_id: &str,
        tunnel_id: &str,
        hostname: &str,
        service: &str,
    ) -> Result<()> {
        self.call(
            "PUT",
            &format!("/accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations"),
            Some(json!({"config": {"ingress": [
                {"hostname": hostname, "service": service, "originRequest": {}},
                {"service": "http_status:404"}
            ]}})),
        )?;
        Ok(())
    }

    pub fn upsert_cname(&self, zone_id: &str, hostname: &str, target: &str) -> Result<()> {
        let existing: Vec<Value> = self.list(&format!(
            "/zones/{zone_id}/dns_records?name={}",
            urlencode(hostname)
        ))?;
        let body = json!({"type": "CNAME", "name": hostname, "content": target, "proxied": true,
                          "comment": "BreviKey"});
        match existing.first().and_then(|r| r["id"].as_str()) {
            Some(id) => {
                self.call(
                    "PUT",
                    &format!("/zones/{zone_id}/dns_records/{id}"),
                    Some(body),
                )?;
            }
            None => {
                self.call("POST", &format!("/zones/{zone_id}/dns_records"), Some(body))?;
            }
        }
        Ok(())
    }

    /// Creates a Service Token or, if one with that name already exists, rotates
    /// its secret (the client_id stays the same). That way, running the wizard
    /// again leaves no orphaned tokens. Returns (id, client_id, client_secret).
    pub fn create_service_token(
        &self,
        account_id: &str,
        name: &str,
    ) -> Result<(String, String, String)> {
        let base = format!("/accounts/{account_id}/access/service_tokens");
        let existing: Vec<Value> = self.list(&base)?;
        let s = |v: &Value, k: &str| {
            v[k].as_str()
                .map(str::to_string)
                .ok_or_else(|| api_err(format!("missing {k}")))
        };
        if let Some(t) = existing.iter().find(|t| t["name"] == name) {
            let id = s(t, "id")?;
            let v = self.call("POST", &format!("{base}/{id}/rotate"), Some(json!({})))?;
            let client_id = v["client_id"]
                .as_str()
                .map(str::to_string)
                .map_or_else(|| s(t, "client_id"), Ok)?;
            return Ok((id, client_id, s(&v, "client_secret")?));
        }
        let v = self.call(
            "POST",
            &base,
            Some(json!({"name": name, "duration": "forever"})),
        )?;
        Ok((s(&v, "id")?, s(&v, "client_id")?, s(&v, "client_secret")?))
    }

    /// Creates or updates the Access application for `hostname`, allowing only
    /// the given Service Token. Returns the application's id.
    pub fn ensure_access_app(
        &self,
        account_id: &str,
        hostname: &str,
        service_token_id: &str,
    ) -> Result<String> {
        let policy_name = format!("BreviKey {hostname}");
        let policy_body = json!({
            "name": policy_name,
            "decision": "non_identity",
            "include": [{"service_token": {"token_id": service_token_id}}]
        });
        let policies: Vec<Value> = self.list(&format!("/accounts/{account_id}/access/policies"))?;
        let policy = match policies
            .iter()
            .find(|p| p["name"] == policy_name.as_str())
            .and_then(|p| p["id"].as_str())
        {
            Some(id) => self.call(
                "PUT",
                &format!("/accounts/{account_id}/access/policies/{id}"),
                Some(policy_body),
            )?,
            None => self.call(
                "POST",
                &format!("/accounts/{account_id}/access/policies"),
                Some(policy_body),
            )?,
        };
        let policy_id = policy["id"]
            .as_str()
            .ok_or_else(|| api_err("policy has no id"))?
            .to_string();
        let body = json!({
            "name": format!("BreviKey ({hostname})"),
            "domain": hostname,
            "type": "self_hosted",
            "session_duration": "24h",
            "policies": [{"id": policy_id, "precedence": 1}]
        });
        let apps: Vec<Value> = self.list(&format!("/accounts/{account_id}/access/apps"))?;
        let existing = apps
            .iter()
            .find(|a| a["domain"] == hostname)
            .and_then(|a| a["id"].as_str());
        let v = match existing {
            Some(id) => self.call(
                "PUT",
                &format!("/accounts/{account_id}/access/apps/{id}"),
                Some(body),
            )?,
            None => self.call(
                "POST",
                &format!("/accounts/{account_id}/access/apps"),
                Some(body),
            )?,
        };
        v["id"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| api_err("application has no id"))
    }

    /// Runs the whole setup. `progress` receives one message per step.
    pub fn run_setup(
        &self,
        opts: &SetupOptions,
        mut progress: impl FnMut(&str),
    ) -> Result<SetupResult> {
        let a = &opts.account_id;
        progress("Verifying the token…");
        let token_id = self.verify()?;

        let missing = self.preflight(a, &opts.zone.id);
        let needs_access = |p: &&str| p.contains("Access");
        let missing: Vec<_> = missing
            .into_iter()
            .filter(|p| opts.access || !needs_access(p))
            .collect();
        if !missing.is_empty() {
            return Err(Error::Cloud(format!(
                "the token is missing permissions: {}. Edit it at dash.cloudflare.com/profile/api-tokens and try again.",
                missing.join(", ")
            )));
        }

        progress(&format!("Creating R2 bucket \"{}\"…", opts.bucket));
        let backup = match self.ensure_bucket(a, &opts.bucket) {
            Ok(()) => {
                let (key, secret) = r2_credentials_from_token(&token_id, &self.token);
                Some(BackupConfig::CloudflareR2 {
                    account_id: a.clone(),
                    bucket: opts.bucket.clone(),
                    access_key_id: key,
                    secret_access_key: secret,
                    prefix: crate::model::default_prefix(),
                })
            }
            Err(e) => {
                progress(&format!(
                    "Warning: couldn't set up R2 ({e}). You can configure it later."
                ));
                None
            }
        };

        let tunnel_name = format!("brevikey-{}", opts.hostname.replace('.', "-"));
        progress(&format!("Creating tunnel \"{tunnel_name}\"…"));
        const TUNNEL: &str = "Account · Cloudflare Tunnel · Edit";
        let (tunnel_id, tunnel_token) =
            self.ensure_tunnel(a, &tunnel_name).map_err(need(TUNNEL))?;
        self.configure_tunnel(
            a,
            &tunnel_id,
            &opts.hostname,
            &format!("http://localhost:{}", opts.local_port),
        )
        .map_err(need(TUNNEL))?;

        progress(&format!("Pointing {} to the tunnel…", opts.hostname));
        self.upsert_cname(
            &opts.zone.id,
            &opts.hostname,
            &format!("{tunnel_id}.cfargotunnel.com"),
        )
        .map_err(need("Zone · DNS · Edit"))?;

        let mut cloud = CloudSetup {
            account_id: a.clone(),
            zone_id: opts.zone.id.clone(),
            hostname: opts.hostname.clone(),
            tunnel_id,
            tunnel_token,
            access_app_id: None,
            service_token_id: None,
            cf_access_client_id: None,
            cf_access_client_secret: None,
            local_port: opts.local_port,
        };
        if opts.access {
            progress("Protecting with Cloudflare Access (Service Token)…");
            let (st_id, cid, secret) = self
                .create_service_token(a, &format!("BreviKey {}", opts.hostname))
                .map_err(need("Account · Access: Service Tokens · Edit"))?;
            let app_id = self
                .ensure_access_app(a, &opts.hostname, &st_id)
                .map_err(need("Account · Access: Apps and Policies · Edit"))?;
            cloud.access_app_id = Some(app_id);
            cloud.service_token_id = Some(st_id);
            cloud.cf_access_client_id = Some(cid);
            cloud.cf_access_client_secret = Some(secret);
        }
        progress("Done.");
        Ok(SetupResult { cloud, backup })
    }
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_url_contains_permissions() {
        let u = token_template_url();
        assert!(u.starts_with("https://dash.cloudflare.com/profile/api-tokens?"));
        let parsed = url::Url::parse(&u).unwrap();
        let perms = parsed
            .query_pairs()
            .find(|(k, _)| k == "permissionGroupKeys")
            .unwrap()
            .1;
        let v: Value = serde_json::from_str(&perms).unwrap();
        assert!(v
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["key"] == "workers_r2"));
    }

    #[test]
    fn r2_creds() {
        let (k, s) = r2_credentials_from_token("abc", "secret");
        assert_eq!(k, "abc");
        assert_eq!(
            s,
            "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b"
        );
    }
}
