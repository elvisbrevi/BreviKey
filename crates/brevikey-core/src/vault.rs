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

/// On-disk representation: everything sensitive goes inside `data`, encrypted.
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
            .map_err(|e| Error::Format(format!("unreadable file: {e}")))?;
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

/// Checks that some bytes are a valid vault that opens with `password`.
pub fn verify_bytes(bytes: &[u8], password: &str) -> Result<usize> {
    let f = VaultFile::from_bytes(bytes)?;
    let dek = f.unwrap_key(password)?;
    Ok(f.decrypt(&dek)?.entries.len())
}

/// An unlocked vault. Every operation re-reads the file under a lock, so
/// several processes (CLI, MCP server, GUI) can share it.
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

/// Name of the [`Vault::server_token`] token.
pub const SERVER_TOKEN_NAME: &str = "server";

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

/// Maximum length of a stored value. There is no minimum: a value can be any data
/// (a key, a username, an ID…) and may be empty. It's checked on write; longer values
/// stored before the limit existed (or in old backups) are kept as they are.
pub const MAX_VALUE_CHARS: usize = 4000;

fn validate_value(value: &str) -> Result<()> {
    if value.chars().count() > MAX_VALUE_CHARS {
        return Err(Error::Invalid(format!(
            "the value exceeds {MAX_VALUE_CHARS} characters"
        )));
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<String> {
    let n = name.trim();
    if n.is_empty() {
        return Err(Error::Invalid("the name can't be empty".into()));
    }
    if n.chars().count() > 128 {
        return Err(Error::Invalid("the name exceeds 128 characters".into()));
    }
    if n.chars().any(|c| c.is_control()) {
        return Err(Error::Invalid(
            "the name contains control characters".into(),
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

    /// Creates a new vault.
    pub fn init(path: &Path, password: &str) -> Result<Self> {
        check_new_password(password)?;
        Self::init_with_kdf(path, password, KdfParams::new_default())
    }

    #[doc(hidden)]
    pub fn init_with_kdf(path: &Path, password: &str, kdf: KdfParams) -> Result<Self> {
        if password.is_empty() {
            return Err(Error::Invalid("the password can't be empty".into()));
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

    /// Opens an existing vault with the master password.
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
            // Another instance replaced the vault (e.g. by restoring a backup from
            // another install): the data key is no longer the same.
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

    /// Reads the current state from disk.
    pub fn read<R>(&mut self, f: impl FnOnce(&VaultData) -> R) -> Result<R> {
        let _l = Lock::shared(&self.path)?;
        self.reload()?;
        Ok(f(&self.data))
    }

    /// Modifies the vault atomically (lock + reload + write).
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

    // ----- Secrets --------------------------------------------------------

    pub fn list(&mut self) -> Result<Vec<EntrySummary>> {
        self.read(|d| {
            let mut v: Vec<EntrySummary> = d.entries.iter().map(EntrySummary::from).collect();
            v.sort_by_key(|e| e.name.to_lowercase());
            v
        })
    }

    /// Searches the name or description for text (case-insensitive).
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

    /// Creates a token. Returns its info and the plaintext token (shown only
    /// once).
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

    /// Token agents use to connect to the server (read-write). It's always the same, so the
    /// connection command doesn't change; if it's revoked, a new one is created.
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
            // If the user already used the name for another token, take the next free one.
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

    /// Validates a plaintext token and returns its info if it's valid.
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

    // ----- Backup and administration --------------------------------------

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

    pub fn setup_tokens(&mut self) -> Result<Vec<String>> {
        self.read(|d| d.setup_tokens.clone())
    }

    pub fn set_setup_tokens(&mut self, ids: Vec<String>) -> Result<()> {
        self.mutate(|d| {
            d.setup_tokens = ids;
            Ok(())
        })
    }

    /// The vault's encrypted bytes, exactly as on disk.
    pub fn encrypted_bytes(&self) -> Result<Vec<u8>> {
        let _l = Lock::shared(&self.path)?;
        Ok(fs::read(&self.path)?)
    }

    /// Replaces the vault with another one (e.g. a backup). The new one must open
    /// with `password`; from then on this instance uses its key.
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
        // Check the current password.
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

/// Minimum length of a new master password.
pub const MIN_PASSWORD_CHARS: usize = 8;

fn check_new_password(p: &str) -> Result<()> {
    if p.chars().count() < MIN_PASSWORD_CHARS {
        return Err(Error::Invalid(format!(
            "the master password must be at least {MIN_PASSWORD_CHARS} characters long"
        )));
    }
    Ok(())
}

/// Writes vault bytes to `path` when none exists yet (initial restore).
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

/// Writes a file created with 0600 permissions from the start (owner only).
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
        let e = v.add(ne("API_KEY", "test key", "s3cr3t")).unwrap();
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
                    description: Some("new".into()),
                    value: Some("v2".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(u.description, "new");
        // No minimum, and a maximum of MAX_VALUE_CHARS characters (counted as characters, not bytes).
        v.add(ne("EMPTY", "", "")).unwrap();
        v.add(ne("LONG", "", &"€".repeat(MAX_VALUE_CHARS))).unwrap();
        assert!(v
            .add(ne("TOO_LONG", "", &"a".repeat(MAX_VALUE_CHARS + 1)))
            .is_err());
        let long = EntryUpdate {
            value: Some("a".repeat(MAX_VALUE_CHARS + 1)),
            ..Default::default()
        };
        assert!(v.update("API_KEY", long).is_err());
        v.remove("EMPTY").unwrap();
        v.remove("LONG").unwrap();
        assert_eq!(v.search("NEW").unwrap().len(), 1);
        v.remove("API_KEY").unwrap();
        assert!(v.list().unwrap().is_empty());
        assert!(matches!(v.get("API_KEY"), Err(Error::NotFound(_))));
    }

    #[test]
    fn file_is_encrypted_and_password_checked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.bkv");
        let mut v = new_vault(&dir);
        v.add(ne("NAME", "secret description", "super-secret-value"))
            .unwrap();
        let raw = String::from_utf8(fs::read(&path).unwrap()).unwrap();
        assert!(!raw.contains("super-secret-value"));
        assert!(!raw.contains("secret description"));
        assert!(matches!(
            Vault::unlock(&path, "wrong"),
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
        assert!(v.authenticate("bk_fake").unwrap().is_none());
        v.revoke_token("laptop").unwrap();
        assert!(v.authenticate(&plain).unwrap().is_none());

        // The server token is stable and, if revoked, gets renewed.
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
        // If another token uses the name, it doesn't fail: it takes another name.
        v.revoke_token(SERVER_TOKEN_NAME).unwrap();
        v.create_token(SERVER_TOKEN_NAME, Scope::Read).unwrap();
        let s3 = v.server_token().unwrap();
        assert_eq!(v.authenticate(&s3).unwrap().unwrap().name, "server-2");
    }

    #[test]
    fn change_password_and_restore() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.bkv");
        let mut v = new_vault(&dir);
        v.add(ne("X", "", "1")).unwrap();
        let snapshot = v.encrypted_bytes().unwrap();
        assert!(v.change_password("pw", "short").is_err());
        v.change_password("pw", "new-password").unwrap();
        assert!(Vault::unlock(&path, "pw").is_err());
        let mut v2 = Vault::unlock(&path, "new-password").unwrap();
        v2.add(ne("Y", "", "2")).unwrap();
        assert_eq!(verify_bytes(&snapshot, "pw").unwrap(), 1);
        v2.replace_with(&snapshot, "pw").unwrap();
        assert_eq!(v2.list().unwrap().len(), 1);
        assert!(Vault::unlock(&path, "pw").is_ok());
    }
}
