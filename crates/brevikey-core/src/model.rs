use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Un texto cifrado con su descripción.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    /// Identificador legible y único, p. ej. `OPENAI_API_KEY`.
    pub name: String,
    pub description: String,
    pub value: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("description", &self.description)
            .field("value", &"<oculto>")
            .finish()
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

/// Vista de un secreto sin su valor (para listados).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntrySummary {
    pub id: String,
    pub name: String,
    pub description: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<&Entry> for EntrySummary {
    fn from(e: &Entry) -> Self {
        Self {
            id: e.id.clone(),
            name: e.name.clone(),
            description: e.description.clone(),
            created_at: e.created_at,
            updated_at: e.updated_at,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct NewEntry {
    pub name: String,
    pub description: String,
    pub value: String,
}

#[derive(Debug, Clone, Default)]
pub struct EntryUpdate {
    pub name: Option<String>,
    pub description: Option<String>,
    pub value: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Puede listar y leer.
    Read,
    /// Puede además crear, editar y eliminar.
    ReadWrite,
}

impl Scope {
    pub fn can_write(self) -> bool {
        matches!(self, Scope::ReadWrite)
    }
}

impl std::str::FromStr for Scope {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "read" | "ro" => Ok(Scope::Read),
            "read_write" | "read-write" | "rw" => Ok(Scope::ReadWrite),
            _ => Err(format!("scope inválido '{s}' (usa read o read-write)")),
        }
    }
}

impl std::fmt::Display for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Scope::Read => "read",
            Scope::ReadWrite => "read-write",
        })
    }
}

/// Token de acceso para agentes. Solo se guarda el hash SHA-256.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenRecord {
    pub id: String,
    pub name: String,
    pub scope: Scope,
    pub hash: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenInfo {
    pub id: String,
    pub name: String,
    pub scope: Scope,
    pub created_at: DateTime<Utc>,
}

impl From<&TokenRecord> for TokenInfo {
    fn from(t: &TokenRecord) -> Self {
        Self {
            id: t.id.clone(),
            name: t.name.clone(),
            scope: t.scope,
            created_at: t.created_at,
        }
    }
}

/// Proveedor de almacenamiento para respaldos.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum BackupConfig {
    CloudflareR2 {
        account_id: String,
        bucket: String,
        access_key_id: String,
        secret_access_key: String,
        #[serde(default = "default_prefix")]
        prefix: String,
    },
    AwsS3 {
        region: String,
        bucket: String,
        access_key_id: String,
        secret_access_key: String,
        #[serde(default = "default_prefix")]
        prefix: String,
    },
}

pub fn default_prefix() -> String {
    "brevikey/".into()
}

impl std::fmt::Debug for BackupConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BackupConfig::CloudflareR2 {
                account_id,
                bucket,
                prefix,
                ..
            } => f
                .debug_struct("CloudflareR2")
                .field("account_id", account_id)
                .field("bucket", bucket)
                .field("prefix", prefix)
                .finish_non_exhaustive(),
            BackupConfig::AwsS3 {
                region,
                bucket,
                prefix,
                ..
            } => f
                .debug_struct("AwsS3")
                .field("region", region)
                .field("bucket", bucket)
                .field("prefix", prefix)
                .finish_non_exhaustive(),
        }
    }
}

/// Contenido en claro de la bóveda (solo vive en memoria).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultData {
    #[serde(default)]
    pub entries: Vec<Entry>,
    #[serde(default)]
    pub tokens: Vec<TokenRecord>,
    #[serde(default)]
    pub backup: Option<BackupConfig>,
    #[serde(default)]
    pub cloud: Option<crate::cloudflare::CloudSetup>,
    /// Token del servidor en claro (cifrado con el resto de la bóveda), para poder mostrar
    /// siempre el mismo comando de conexión.
    #[serde(default)]
    pub server_token: Option<String>,
}
