use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("la bóveda no existe en {0}; ejecuta `brevikey init`")]
    VaultNotFound(String),
    #[error("ya existe una bóveda en {0}")]
    VaultExists(String),
    #[error("contraseña incorrecta o bóveda dañada")]
    BadPassword,
    #[error("la bóveda fue reemplazada por otra (p. ej. al restaurar un respaldo); vuelve a desbloquearla")]
    VaultReplaced,
    #[error("no existe un secreto con nombre o id '{0}'")]
    NotFound(String),
    #[error("ya existe un secreto llamado '{0}'")]
    DuplicateName(String),
    #[error("ya existe un token llamado '{0}'")]
    DuplicateToken(String),
    #[error("dato inválido: {0}")]
    Invalid(String),
    #[error("formato de bóveda no soportado: {0}")]
    Format(String),
    #[error("respaldo: {0}")]
    Backup(String),
    #[error("Cloudflare: {0}")]
    Cloud(String),
    #[error("Cloudflare API {path} (HTTP {status}): {message}")]
    CloudApi {
        status: u16,
        path: String,
        message: String,
    },
    #[error("E/S: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
