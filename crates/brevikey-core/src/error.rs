use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("no vault at {0}; run `brevikey init`")]
    VaultNotFound(String),
    #[error("a vault already exists at {0}")]
    VaultExists(String),
    #[error("wrong password or damaged vault")]
    BadPassword,
    #[error("the vault was replaced by another one (e.g. by restoring a backup); unlock it again")]
    VaultReplaced,
    #[error("no secret with name or id '{0}'")]
    NotFound(String),
    #[error("a secret named '{0}' already exists")]
    DuplicateName(String),
    #[error("a token named '{0}' already exists")]
    DuplicateToken(String),
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("unsupported vault format: {0}")]
    Format(String),
    #[error("backup: {0}")]
    Backup(String),
    #[error("Cloudflare: {0}")]
    Cloud(String),
    #[error("Cloudflare API {path} (HTTP {status}): {message}")]
    CloudApi {
        status: u16,
        path: String,
        message: String,
    },
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
