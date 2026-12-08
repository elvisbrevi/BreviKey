//! Respaldos en almacenamiento en la nube.
//!
//! Se sube el archivo de la bóveda **ya cifrado**; el proveedor nunca ve los
//! datos en claro. Se soportan Cloudflare R2 y AWS S3 (misma API).

use std::time::Duration;

use rusty_s3::{actions::ListObjectsV2, Bucket, Credentials, S3Action, UrlStyle};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::model::BackupConfig;

const SIGN_TTL: Duration = Duration::from_secs(300);
const MAX_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupObject {
    pub key: String,
    pub size: Option<u64>,
    pub last_modified: Option<String>,
}

/// Proveedores que muestra la interfaz.
pub const PROVIDERS: &[(&str, &str, bool)] = &[
    ("cloudflare_r2", "Cloudflare R2", true),
    ("aws_s3", "AWS S3", true),
];

pub struct BackupClient {
    bucket: Bucket,
    creds: Credentials,
    prefix: String,
}

fn err(e: impl std::fmt::Display) -> Error {
    Error::Backup(e.to_string())
}

impl BackupClient {
    pub fn new(cfg: &BackupConfig) -> Result<Self> {
        let (endpoint, style, region, bucket, key_id, secret, prefix) = match cfg {
            BackupConfig::CloudflareR2 {
                account_id,
                bucket,
                access_key_id,
                secret_access_key,
                prefix,
            } => (
                std::env::var("BREVIKEY_R2_ENDPOINT")
                    .unwrap_or_else(|_| format!("https://{account_id}.r2.cloudflarestorage.com")),
                UrlStyle::Path,
                "auto",
                bucket,
                access_key_id,
                secret_access_key,
                prefix,
            ),
            BackupConfig::AwsS3 {
                region,
                bucket,
                access_key_id,
                secret_access_key,
                prefix,
            } => match std::env::var("BREVIKEY_S3_ENDPOINT") {
                Ok(e) => (
                    e,
                    UrlStyle::Path,
                    region.as_str(),
                    bucket,
                    access_key_id,
                    secret_access_key,
                    prefix,
                ),
                // Los buckets con puntos rompen el certificado en estilo virtual-host.
                Err(_) => (
                    format!("https://s3.{region}.amazonaws.com"),
                    if bucket.contains('.') {
                        UrlStyle::Path
                    } else {
                        UrlStyle::VirtualHost
                    },
                    region.as_str(),
                    bucket,
                    access_key_id,
                    secret_access_key,
                    prefix,
                ),
            },
        };
        let endpoint = endpoint.parse().map_err(err)?;
        let bucket =
            Bucket::new(endpoint, style, bucket.clone(), region.to_string()).map_err(err)?;
        let mut prefix = prefix.clone();
        if !prefix.is_empty() && !prefix.ends_with('/') {
            prefix.push('/');
        }
        Ok(Self {
            bucket,
            creds: Credentials::new(key_id, secret),
            prefix,
        })
    }

    fn agent() -> ureq::Agent {
        crate::http_agent(Duration::from_secs(120), true)
    }

    /// Sube una copia con marca de tiempo y actualiza `latest.bkv`.
    pub fn upload(&self, bytes: &[u8]) -> Result<String> {
        let ts = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
        let key = format!("{}vault-{ts}.bkv", self.prefix);
        let latest = format!("{}latest.bkv", self.prefix);
        let agent = Self::agent();
        for k in [&key, &latest] {
            let url = self.bucket.put_object(Some(&self.creds), k).sign(SIGN_TTL);
            agent.put(url.as_str()).send(bytes).map_err(err)?;
        }
        Ok(key)
    }

    pub fn list(&self) -> Result<Vec<BackupObject>> {
        let agent = Self::agent();
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut action: ListObjectsV2<'_> = self.bucket.list_objects_v2(Some(&self.creds));
            action.with_prefix(self.prefix.as_str());
            if let Some(t) = &token {
                action.with_continuation_token(t.clone());
            }
            let url = action.sign(SIGN_TTL);
            let body = agent
                .get(url.as_str())
                .call()
                .map_err(err)?
                .body_mut()
                .read_to_string()
                .map_err(err)?;
            let parsed = ListObjectsV2::parse_response(&body).map_err(err)?;
            out.extend(parsed.contents.into_iter().map(|c| BackupObject {
                key: c.key,
                size: c.size,
                last_modified: c.last_modified,
            }));
            match parsed.next_continuation_token {
                Some(t) if !t.is_empty() => token = Some(t),
                _ => break,
            }
        }
        out.sort_by(|a, b| b.key.cmp(&a.key));
        Ok(out)
    }

    /// Descarga un respaldo. Con `None` descarga el más reciente.
    pub fn download(&self, key: Option<&str>) -> Result<Vec<u8>> {
        let key = match key {
            Some(k) if k.contains('/') || self.prefix.is_empty() => k.to_string(),
            Some(k) => format!("{}{k}", self.prefix),
            None => format!("{}latest.bkv", self.prefix),
        };
        let url = self
            .bucket
            .get_object(Some(&self.creds), &key)
            .sign(SIGN_TTL);
        Self::agent()
            .get(url.as_str())
            .call()
            .map_err(err)?
            .body_mut()
            .with_config()
            .limit(MAX_BYTES)
            .read_to_vec()
            .map_err(err)
    }
}
