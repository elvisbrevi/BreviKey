use std::path::PathBuf;

/// Directorio de datos de BreviKey. Se puede cambiar con `BREVIKEY_HOME`.
pub fn home_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("BREVIKEY_HOME") {
        return PathBuf::from(p);
    }
    directories::ProjectDirs::from("dev", "brevi", "BreviKey")
        .map(|d| d.data_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from(".brevikey"))
}

pub fn vault_path() -> PathBuf {
    if let Some(p) = std::env::var_os("BREVIKEY_VAULT") {
        return PathBuf::from(p);
    }
    home_dir().join("vault.bkv")
}
