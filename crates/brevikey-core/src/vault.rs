use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::Utc;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::crypto::{self, KdfParams, Key, Sealed};
use crate::error::{Error, Result};
use crate::model::*;

const FORMAT: &str = "brevikey-vault";
const VERSION: u32 = 1;
const AAD_DEK: &[u8] = b"brevikey:v1:dek";
const AAD_DATA: &[u8] = b"brevikey:v1:data";
pub const TOKEN_PREFIX: &str = "bk_";

/// Representación en disco: todo lo sensible va dentro de `data`, cifrado.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    pub format: String,
    pub version: u32,
    pub kdf: KdfParams,
    pub wrapped_key: Sealed,
    pub data: Sealed,
}

impl VaultFile {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let f: VaultFile = serde_json::from_slice(bytes)
            .map_err(|e| Error::Format(format!("archivo ilegible: {e}")))?;
        if f.format != FORMAT || f.version != VERSION {
            return Err(Error::Format(format!("{} v{}", f.format, f.version)));
        }
        Ok(f)
    }

    fn unwrap_key(&self, password: &str) -> Result<Key> {
        let kek = self.kdf.derive(password)?;
        let raw = crypto::open(&kek, &self.wrapped_key, AAD_DEK)?;
        let arr: [u8; 32] = raw.as_slice().try_into().map_err(|_| Error::BadPassword)?;
        Ok(zeroize::Zeroizing::new(arr))
    }

    fn decrypt(&self, dek: &Key) -> Result<VaultData> {
        let raw = crypto::open(dek, &self.data, AAD_DATA)?;
        Ok(serde_json::from_slice(&raw)?)
    }
}

/// Comprueba que unos bytes son una bóveda válida que abre con `password`.
pub fn verify_bytes(bytes: &[u8], password: &str) -> Result<usize> {
    let f = VaultFile::from_bytes(bytes)?;
    let dek = f.unwrap_key(password)?;
    Ok(f.decrypt(&dek)?.entries.len())
}

/// Bóveda desbloqueada. Cada operación vuelve a leer el archivo bajo un
/// bloqueo, así varios procesos (CLI, servidor MCP, GUI) pueden compartirla.
pub struct Vault {
    path: PathBuf,
    dek: Key,
    file: VaultFile,
    data: VaultData,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

fn lock_path(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".lock");
    PathBuf::from(p)
}

struct Lock(File);
impl Lock {
    fn exclusive(path: &Path) -> Result<Self> {
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(lock_path(path))?;
        f.lock()?;
        Ok(Lock(f))
    }
    fn shared(path: &Path) -> Result<Self> {
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(lock_path(path))?;
        f.lock_shared()?;
        Ok(Lock(f))
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn new_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..12].to_string()
}

/// Nombre del token de [`Vault::server_token`].
pub const SERVER_TOKEN_NAME: &str = "servidor";

fn new_token(name: &str, scope: Scope) -> Result<(TokenRecord, String)> {
    let name = validate_name(name)?;
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let plain = format!(
        "{TOKEN_PREFIX}{}",
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, raw)
    );
    let rec = TokenRecord {
        id: new_id(),
        name,
        scope,
        hash: hash_token(&plain),
        created_at: Utc::now(),
    };
    Ok((rec, plain))
}

fn hash_token(token: &str) -> String {
    let d = Sha256::digest(token.as_bytes());
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// Largo máximo de un valor guardado. No hay mínimo: un valor puede ser cualquier dato
/// (una clave, un usuario, un ID…) y puede quedar vacío. Se valida al escribir; los valores
/// más largos guardados antes del límite (o en respaldos viejos) se conservan tal cual.
pub const MAX_VALUE_CHARS: usize = 200;

fn validate_value(value: &str) -> Result<()> {
    if value.chars().count() > MAX_VALUE_CHARS {
        return Err(Error::Invalid(format!(
            "el valor supera {MAX_VALUE_CHARS} caracteres"
        )));
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<String> {
    let n = name.trim();
    if n.is_empty() {
        return Err(Error::Invalid("el nombre no puede estar vacío".into()));
    }
    if n.chars().count() > 128 {
        return Err(Error::Invalid("el nombre supera 128 caracteres".into()));
    }
    if n.chars().any(|c| c.is_control()) {
        return Err(Error::Invalid(
            "el nombre contiene caracteres de control".into(),
        ));
    }
    Ok(n.to_string())
}

fn find_index(data: &VaultData, key: &str) -> Result<usize> {
    let key = key.trim();
    if let Some(i) = data
        .entries
        .iter()
        .position(|e| e.name == key || e.id == key)
    {
        return Ok(i);
    }
    if let Some(i) = data
        .entries
        .iter()
        .position(|e| e.name.eq_ignore_ascii_case(key))
    {
        return Ok(i);
    }
    if key.len() >= 4 {
        let m: Vec<_> = data
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.id.starts_with(key))
            .collect();
        if m.len() == 1 {
            return Ok(m[0].0);
        }
    }
    Err(Error::NotFound(key.to_string()))
}

impl Vault {
    pub fn exists(path: &Path) -> bool {
        path.exists()
    }

    /// Crea una bóveda nueva.
    pub fn init(path: &Path, password: &str) -> Result<Self> {
        check_new_password(password)?;
        Self::init_with_kdf(path, password, KdfParams::new_default())
    }

    #[doc(hidden)]
    pub fn init_with_kdf(path: &Path, password: &str, kdf: KdfParams) -> Result<Self> {
        if password.is_empty() {
            return Err(Error::Invalid("la contraseña no puede estar vacía".into()));
        }
        if path.exists() {
            return Err(Error::VaultExists(path.display().to_string()));
        }
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let dek = crypto::random_key();
        let kek = kdf.derive(password)?;
        let wrapped_key = crypto::seal(&kek, dek.as_ref(), AAD_DEK)?;
        let data = VaultData::default();
        let file = VaultFile {
            format: FORMAT.into(),
            version: VERSION,
            kdf,
            wrapped_key,
            data: crypto::seal(&dek, &serde_json::to_vec(&data)?, AAD_DATA)?,
        };
        let mut v = Vault {
            path: path.to_path_buf(),
            dek,
            file,
            data,
        };
        let _l = Lock::exclusive(path)?;
        v.write()?;
        Ok(v)
    }

    /// Abre una bóveda existente con la contraseña maestra.
    pub fn unlock(path: &Path, password: &str) -> Result<Self> {
        if !path.exists() {
            return Err(Error::VaultNotFound(path.display().to_string()));
        }
        let _l = Lock::shared(path)?;
        let file = VaultFile::from_bytes(&fs::read(path)?)?;
        let dek = file.unwrap_key(password)?;
        let data = file.decrypt(&dek)?;
        Ok(Vault {
            path: path.to_path_buf(),
            dek,
            file,
            data,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn reload(&mut self) -> Result<()> {
        let file = VaultFile::from_bytes(&fs::read(&self.path)?)?;
        self.data = match file.decrypt(&self.dek) {
            Ok(d) => d,
            // Otra instancia reemplazó la bóveda (p. ej. al restaurar un respaldo
            // de otra instalación): la clave de datos ya no es la misma.
            Err(Error::BadPassword) if file.wrapped_key.ct != self.file.wrapped_key.ct => {
                return Err(Error::VaultReplaced)
            }
            Err(e) => return Err(e),
        };
        self.file = file;
        Ok(())
    }

    fn write(&mut self) -> Result<()> {
        let plain = zeroize::Zeroizing::new(serde_json::to_vec(&self.data)?);
        self.file.data = crypto::seal(&self.dek, &plain, AAD_DATA)?;
        let bytes = serde_json::to_vec_pretty(&self.file)?;
        let tmp = self
            .path
            .with_extension(format!("tmp-{}", std::process::id()));
        write_private(&tmp, &bytes)?;
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// Lee el estado actual del disco.
    pub fn read<R>(&mut self, f: impl FnOnce(&VaultData) -> R) -> Result<R> {
        let _l = Lock::shared(&self.path)?;
        self.reload()?;
        Ok(f(&self.data))
    }

    /// Modifica la bóveda de forma atómica (bloqueo + recarga + escritura).
    pub fn mutate<R>(&mut self, f: impl FnOnce(&mut VaultData) -> Result<R>) -> Result<R> {
        let _l = Lock::exclusive(&self.path)?;
        self.reload()?;
        let r = f(&mut self.data);
        match r {
            Ok(r) => {
                self.write()?;
                Ok(r)
            }
            Err(e) => {
                self.reload()?;
                Err(e)
            }
        }
    }

    // ----- Secretos -------------------------------------------------------

    pub fn list(&mut self) -> Result<Vec<EntrySummary>> {
        self.read(|d| {
            let mut v: Vec<EntrySummary> = d.entries.iter().map(EntrySummary::from).collect();
            v.sort_by_key(|e| e.name.to_lowercase());
            v
        })
    }

    /// Busca por texto en nombre o descripción (sin distinguir mayúsculas).
    pub fn search(&mut self, query: &str) -> Result<Vec<EntrySummary>> {
        let q = query.to_lowercase();
        Ok(self
            .list()?
            .into_iter()
            .filter(|e| {
                e.name.to_lowercase().contains(&q) || e.description.to_lowercase().contains(&q)
            })
            .collect())
    }

    pub fn get(&mut self, key: &str) -> Result<Entry> {
        self.read(|d| find_index(d, key).map(|i| d.entries[i].clone()))?
    }

    pub fn add(&mut self, new: NewEntry) -> Result<Entry> {
        let name = validate_name(&new.name)?;
        validate_value(&new.value)?;
        self.mutate(|d| {
            if d.entries.iter().any(|e| e.name.eq_ignore_ascii_case(&name)) {
                return Err(Error::DuplicateName(name.clone()));
            }
            let now = Utc::now();
            let e = Entry {
                id: new_id(),
                name,
                description: new.description.trim().to_string(),
                value: new.value.clone(),
                created_at: now,
                updated_at: now,
            };
            d.entries.push(e.clone());
            Ok(e)
        })
    }

    pub fn update(&mut self, key: &str, upd: EntryUpdate) -> Result<Entry> {
        let new_name = upd.name.as_deref().map(validate_name).transpose()?;
        if let Some(v) = &upd.value {
            validate_value(v)?;
        }
        self.mutate(|d| {
            let i = find_index(d, key)?;
            if let Some(n) = &new_name {
                if d.entries
                    .iter()
                    .enumerate()
                    .any(|(j, e)| j != i && e.name.eq_ignore_ascii_case(n))
                {
                    return Err(Error::DuplicateName(n.clone()));
                }
            }
            let e = &mut d.entries[i];
            if let Some(n) = new_name {
                e.name = n;
            }
            if let Some(desc) = upd.description {
                e.description = desc.trim().to_string();
            }
            if let Some(v) = upd.value {
                e.value = v;
            }
            e.updated_at = Utc::now();
            Ok(e.clone())
        })
    }

    pub fn remove(&mut self, key: &str) -> Result<EntrySummary> {
        self.mutate(|d| {
            let i = find_index(d, key)?;
            let e = d.entries.remove(i);
            Ok(EntrySummary::from(&e))
        })
    }

    // ----- Tokens ---------------------------------------------------------

    /// Crea un token. Devuelve la información y el token en claro (solo se
    /// muestra una vez).
    pub fn create_token(&mut self, name: &str, scope: Scope) -> Result<(TokenInfo, String)> {
        let (rec, plain) = new_token(name, scope)?;
        let info = TokenInfo::from(&rec);
        self.mutate(|d| {
            if d.tokens.iter().any(|t| t.name == rec.name) {
                return Err(Error::DuplicateToken(rec.name.clone()));
            }
            d.tokens.push(rec);
            Ok(())
        })?;
        Ok((info, plain))
    }

    /// Token con el que se conectan los agentes al servidor (lectura y escritura). Es siempre
    /// el mismo, así el comando de conexión no cambia; si se revoca, se crea otro.
    pub fn server_token(&mut self) -> Result<String> {
        let valid = |d: &VaultData| {
            d.server_token
                .clone()
                .filter(|p| d.tokens.iter().any(|t| t.hash == hash_token(p)))
        };
        if let Some(p) = self.read(valid)? {
            return Ok(p);
        }
        let (mut rec, plain) = new_token(SERVER_TOKEN_NAME, Scope::ReadWrite)?;
        self.mutate(|d| {
            if let Some(p) = valid(d) {
                return Ok(p);
            }
            // Si el usuario ya usó el nombre para otro token, se toma el siguiente libre.
            let taken = |n: &str| d.tokens.iter().any(|t| t.name.eq_ignore_ascii_case(n));
            let mut i = 1;
            while taken(&rec.name) {
                i += 1;
                rec.name = format!("{SERVER_TOKEN_NAME}-{i}");
            }
            d.tokens.push(rec);
            d.server_token = Some(plain.clone());
            Ok(plain)
        })
    }

    pub fn list_tokens(&mut self) -> Result<Vec<TokenInfo>> {
        self.read(|d| d.tokens.iter().map(TokenInfo::from).collect())
    }

    pub fn revoke_token(&mut self, key: &str) -> Result<TokenInfo> {
        self.mutate(|d| {
            let i = d
                .tokens
                .iter()
                .position(|t| t.id == key || t.name == key)
                .ok_or_else(|| Error::NotFound(key.to_string()))?;
            Ok(TokenInfo::from(&d.tokens.remove(i)))
        })
    }

    /// Valida un token en claro y devuelve su información si es válido.
    pub fn authenticate(&mut self, token: &str) -> Result<Option<TokenInfo>> {
        let h = hash_token(token.trim());
        self.read(|d| {
            let mut found = None;
            for t in &d.tokens {
                if bool::from(t.hash.as_bytes().ct_eq(h.as_bytes())) {
                    found = Some(TokenInfo::from(t));
                }
            }
            found
        })
    }

    // ----- Respaldo y administración -------------------------------------

    pub fn backup_config(&mut self) -> Result<Option<BackupConfig>> {
        self.read(|d| d.backup.clone())
    }

    pub fn set_backup_config(&mut self, cfg: Option<BackupConfig>) -> Result<()> {
        self.mutate(|d| {
            d.backup = cfg;
            Ok(())
        })
    }

    pub fn cloud_setup(&mut self) -> Result<Option<crate::cloudflare::CloudSetup>> {
        self.read(|d| d.cloud.clone())
    }

    pub fn set_cloud_setup(&mut self, cloud: Option<crate::cloudflare::CloudSetup>) -> Result<()> {
        self.mutate(|d| {
            d.cloud = cloud;
            Ok(())
        })
    }

    /// Bytes cifrados de la bóveda tal como están en disco.
    pub fn encrypted_bytes(&self) -> Result<Vec<u8>> {
        let _l = Lock::shared(&self.path)?;
        Ok(fs::read(&self.path)?)
    }

    /// Reemplaza la bóveda por otra (p. ej. un respaldo). La nueva debe abrir
    /// con `password`; a partir de ahí esta instancia usa su clave.
    pub fn replace_with(&mut self, bytes: &[u8], password: &str) -> Result<()> {
        let file = VaultFile::from_bytes(bytes)?;
        let dek = file.unwrap_key(password)?;
        let data = file.decrypt(&dek)?;
        let _l = Lock::exclusive(&self.path)?;
        let backup = self.path.with_extension("bkv.prev");
        let _ = fs::copy(&self.path, &backup);
        self.dek = dek;
        self.file = file;
        self.data = data;
        self.write()
    }

    pub fn change_password(&mut self, old: &str, new: &str) -> Result<()> {
        check_new_password(new)?;
        let _l = Lock::exclusive(&self.path)?;
        self.reload()?;
        // Verifica la contraseña actual.
        self.file.unwrap_key(old)?;
        let kdf = KdfParams {
            salt: KdfParams::new_default().salt,
            ..self.file.kdf.clone()
        };
        let kek = kdf.derive(new)?;
        self.file.wrapped_key = crypto::seal(&kek, self.dek.as_ref(), AAD_DEK)?;
        self.file.kdf = kdf;
        self.write()
    }
}

/// Largo mínimo de una contraseña maestra nueva.
pub const MIN_PASSWORD_CHARS: usize = 8;

fn check_new_password(p: &str) -> Result<()> {
    if p.chars().count() < MIN_PASSWORD_CHARS {
        return Err(Error::Invalid(format!(
            "la contraseña maestra debe tener al menos {MIN_PASSWORD_CHARS} caracteres"
        )));
    }
    Ok(())
}

/// Escribe bytes de una bóveda en `path` cuando aún no existe ninguna (restauración inicial).
pub fn restore_new(path: &Path, bytes: &[u8], password: &str) -> Result<Vault> {
    if path.exists() {
        return Err(Error::VaultExists(path.display().to_string()));
    }
    verify_bytes(bytes, password)?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    write_private(&tmp, bytes)?;
    fs::rename(&tmp, path)?;
    Vault::unlock(path, password)
}

/// Escribe un archivo creado ya con permisos 0600 (solo el dueño).
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_vault(dir: &tempfile::TempDir) -> Vault {
        Vault::init_with_kdf(
            &dir.path().join("v.bkv"),
            "pw",
            KdfParams::new_insecure_for_tests(),
        )
        .unwrap()
    }

    fn ne(name: &str, desc: &str, value: &str) -> NewEntry {
        NewEntry {
            name: name.into(),
            description: desc.into(),
            value: value.into(),
        }
    }

    #[test]
    fn crud() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = new_vault(&dir);
        let e = v.add(ne("API_KEY", "clave de prueba", "s3cr3t")).unwrap();
        assert!(matches!(
            v.add(ne("api_key", "", "x")),
            Err(Error::DuplicateName(_))
        ));
        assert_eq!(v.get("API_KEY").unwrap().value, "s3cr3t");
        assert_eq!(v.get(&e.id).unwrap().name, "API_KEY");
        assert_eq!(v.get(&e.id[..6]).unwrap().name, "API_KEY");
        let u = v
            .update(
                "API_KEY",
                EntryUpdate {
                    description: Some("nueva".into()),
                    value: Some("v2".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(u.description, "nueva");
        // Sin mínimo y con máximo de 200 caracteres (contados como caracteres, no bytes).
        v.add(ne("VACIO", "", "")).unwrap();
        v.add(ne("LARGO", "", &"ñ".repeat(MAX_VALUE_CHARS)))
            .unwrap();
        assert!(v
            .add(ne("DEMASIADO", "", &"a".repeat(MAX_VALUE_CHARS + 1)))
            .is_err());
        let largo = EntryUpdate {
            value: Some("a".repeat(MAX_VALUE_CHARS + 1)),
            ..Default::default()
        };
        assert!(v.update("API_KEY", largo).is_err());
        v.remove("VACIO").unwrap();
        v.remove("LARGO").unwrap();
        assert_eq!(v.search("NUEV").unwrap().len(), 1);
        v.remove("API_KEY").unwrap();
        assert!(v.list().unwrap().is_empty());
        assert!(matches!(v.get("API_KEY"), Err(Error::NotFound(_))));
    }

    #[test]
    fn file_is_encrypted_and_password_checked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.bkv");
        let mut v = new_vault(&dir);
        v.add(ne("NAME", "descripcion secreta", "valor-super-secreto"))
            .unwrap();
        let raw = String::from_utf8(fs::read(&path).unwrap()).unwrap();
        assert!(!raw.contains("valor-super-secreto"));
        assert!(!raw.contains("descripcion secreta"));
        assert!(matches!(
            Vault::unlock(&path, "mal"),
            Err(Error::BadPassword)
        ));
        assert_eq!(Vault::unlock(&path, "pw").unwrap().list().unwrap().len(), 1);
    }

    #[test]
    fn two_handles_see_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.bkv");
        let mut a = new_vault(&dir);
        let mut b = Vault::unlock(&path, "pw").unwrap();
        a.add(ne("A", "", "1")).unwrap();
        b.add(ne("B", "", "2")).unwrap();
        assert_eq!(a.list().unwrap().len(), 2);
    }

    #[test]
    fn other_handle_detects_replaced_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.bkv");
        let mut a = new_vault(&dir);
        let other = tempfile::tempdir().unwrap();
        let mut b = new_vault(&other);
        b.add(ne("B", "", "1")).unwrap();
        let foreign = b.encrypted_bytes().unwrap();
        let mut c = Vault::unlock(&path, "pw").unwrap();
        c.replace_with(&foreign, "pw").unwrap();
        assert!(matches!(a.list(), Err(Error::VaultReplaced)));
        assert_eq!(c.list().unwrap().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let v = new_vault(&dir);
        let mode = fs::metadata(v.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let bytes = v.encrypted_bytes().unwrap();
        let p2 = dir.path().join("r.bkv");
        restore_new(&p2, &bytes, "pw").unwrap();
        assert_eq!(
            fs::metadata(&p2).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn tokens() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = new_vault(&dir);
        let (info, plain) = v.create_token("laptop", Scope::Read).unwrap();
        assert!(plain.starts_with(TOKEN_PREFIX));
        assert_eq!(v.authenticate(&plain).unwrap().unwrap().id, info.id);
        assert!(v.authenticate("bk_falso").unwrap().is_none());
        v.revoke_token("laptop").unwrap();
        assert!(v.authenticate(&plain).unwrap().is_none());

        // El token del servidor es estable y, si se revoca, se renueva.
        let s1 = v.server_token().unwrap();
        assert_eq!(v.server_token().unwrap(), s1);
        assert_eq!(
            v.authenticate(&s1).unwrap().unwrap().scope,
            Scope::ReadWrite
        );
        v.revoke_token(SERVER_TOKEN_NAME).unwrap();
        let s2 = v.server_token().unwrap();
        assert_ne!(s1, s2);
        assert!(v.authenticate(&s2).unwrap().is_some());
        // Si el nombre lo usa otro token, no falla: toma otro nombre.
        v.revoke_token(SERVER_TOKEN_NAME).unwrap();
        v.create_token(SERVER_TOKEN_NAME, Scope::Read).unwrap();
        let s3 = v.server_token().unwrap();
        assert_eq!(v.authenticate(&s3).unwrap().unwrap().name, "servidor-2");
    }

    #[test]
    fn change_password_and_restore() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.bkv");
        let mut v = new_vault(&dir);
        v.add(ne("X", "", "1")).unwrap();
        let snapshot = v.encrypted_bytes().unwrap();
        assert!(v.change_password("pw", "corta").is_err());
        v.change_password("pw", "nueva-clave").unwrap();
        assert!(Vault::unlock(&path, "pw").is_err());
        let mut v2 = Vault::unlock(&path, "nueva-clave").unwrap();
        v2.add(ne("Y", "", "2")).unwrap();
        assert_eq!(verify_bytes(&snapshot, "pw").unwrap(), 1);
        v2.replace_with(&snapshot, "pw").unwrap();
        assert_eq!(v2.list().unwrap().len(), 1);
        assert!(Vault::unlock(&path, "pw").is_ok());
    }
}
