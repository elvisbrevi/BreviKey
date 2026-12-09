//! Localiza o descarga `cloudflared`, el conector de Cloudflare Tunnel.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::error::{Error, Result};

const LATEST: &str = "https://api.github.com/repos/cloudflare/cloudflared/releases/latest";

fn exe_name() -> &'static str {
    if cfg!(windows) {
        "cloudflared.exe"
    } else {
        "cloudflared"
    }
}

/// Ruta donde BreviKey guarda su propia copia de cloudflared.
pub fn managed_path() -> PathBuf {
    crate::paths::home_dir().join("bin").join(exe_name())
}

fn works(p: &Path) -> bool {
    Command::new(p)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Busca cloudflared: primero la copia gestionada, luego el PATH.
pub fn find() -> Option<PathBuf> {
    let managed = managed_path();
    if managed.exists() && works(&managed) {
        return Some(managed);
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(exe_name()))
        .find(|p| p.exists() && works(p))
}

fn asset() -> Result<(&'static str, bool)> {
    let a = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => ("cloudflared-linux-amd64", false),
        ("linux", "aarch64") => ("cloudflared-linux-arm64", false),
        ("linux", "arm") => ("cloudflared-linux-arm", false),
        ("macos", "x86_64") => ("cloudflared-darwin-amd64.tgz", true),
        ("macos", "aarch64") => ("cloudflared-darwin-arm64.tgz", true),
        ("windows", "x86_64") => ("cloudflared-windows-amd64.exe", false),
        (os, arch) => {
            return Err(Error::Cloud(format!(
                "no hay descarga automática de cloudflared para {os}/{arch}; instálalo manualmente"
            )))
        }
    };
    Ok(a)
}

/// Devuelve cloudflared, descargándolo si hace falta.
pub fn ensure() -> Result<PathBuf> {
    if let Some(p) = find() {
        return Ok(p);
    }
    let (name, tgz) = asset()?;
    let dest = managed_path();
    std::fs::create_dir_all(dest.parent().expect("tiene padre"))?;
    let agent = crate::http_agent(Duration::from_secs(300), true);
    let dl_err = |e: ureq::Error| Error::Cloud(format!("descargando cloudflared: {e}"));
    let release = agent
        .get(LATEST)
        .call()
        .map_err(dl_err)?
        .body_mut()
        .read_to_string()
        .map_err(dl_err)?;
    let release: serde_json::Value = serde_json::from_str(&release)
        .map_err(|e| Error::Cloud(format!("respuesta de GitHub: {e}")))?;
    let a = release["assets"]
        .as_array()
        .and_then(|l| l.iter().find(|a| a["name"] == name))
        .ok_or_else(|| Error::Cloud(format!("la última versión de cloudflared no trae {name}")))?;
    let (Some(url), Some(digest)) = (a["browser_download_url"].as_str(), a["digest"].as_str())
    else {
        return Err(Error::Cloud(format!(
            "GitHub no publica la suma SHA-256 de {name}"
        )));
    };
    let bytes = agent
        .get(url)
        .call()
        .map_err(dl_err)?
        .body_mut()
        .with_config()
        .limit(200 * 1024 * 1024)
        .read_to_vec()
        .map_err(dl_err)?;
    verify_digest(&bytes, digest)?;
    if tgz {
        let tmp = dest.with_extension("tgz");
        std::fs::write(&tmp, &bytes)?;
        let st = Command::new("tar")
            .arg("-xzf")
            .arg(&tmp)
            .arg("-C")
            .arg(dest.parent().expect("tiene padre"))
            .status()?;
        let _ = std::fs::remove_file(&tmp);
        if !st.success() {
            return Err(Error::Cloud("no se pudo descomprimir cloudflared".into()));
        }
    } else {
        std::fs::write(&dest, &bytes)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755))?;
    }
    if !works(&dest) {
        return Err(Error::Cloud(
            "cloudflared descargado pero no se puede ejecutar".into(),
        ));
    }
    Ok(dest)
}

/// Compara con el `digest` que GitHub publica para cada asset ("sha256:<hex>").
fn verify_digest(bytes: &[u8], digest: &str) -> Result<()> {
    use sha2::{Digest, Sha256};
    let got = format!("{:x}", Sha256::digest(bytes));
    match digest.strip_prefix("sha256:") {
        Some(want) if want.eq_ignore_ascii_case(&got) => Ok(()),
        _ => Err(Error::Cloud(format!(
            "la suma SHA-256 de cloudflared no coincide (esperada {digest}, obtenida sha256:{got}); no se instaló"
        ))),
    }
}

/// Comando para correr el túnel. El token va por variable de entorno para que
/// no aparezca en la lista de procesos.
pub fn run_command(bin: &Path, tunnel_token: &str) -> Command {
    let mut c = Command::new(bin);
    c.args(["tunnel", "--no-autoupdate", "run"])
        .env("TUNNEL_TOKEN", tunnel_token);
    c
}

/// Quick Tunnel: expone `local_url` en una URL pública de trycloudflare.com sin cuenta ni
/// dominio. La URL cambia cada vez que se lanza.
pub fn quick_command(bin: &Path, local_url: &str) -> Result<Command> {
    // Configuración vacía: con un ~/.cloudflared/config.yml de otro túnel, el Quick Tunnel falla.
    let empty = crate::paths::home_dir().join("cloudflared-quick.yml");
    std::fs::create_dir_all(crate::paths::home_dir())?;
    std::fs::write(&empty, "")?;
    let mut c = Command::new(bin);
    c.arg("tunnel")
        .arg("--config")
        .arg(&empty)
        .args(["--no-autoupdate", "--url", local_url]);
    Ok(c)
}

/// Extrae la URL pública de una línea del registro de un Quick Tunnel.
pub fn quick_url(line: &str) -> Option<String> {
    let start = line.find("https://")?;
    let url: String = line[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '/' | '.' | '-'))
        .collect();
    is_quick_url(&url).then_some(url)
}

/// ¿Es una URL de Quick Tunnel (cambia en cada encendido)?
pub fn is_quick_url(url: &str) -> bool {
    url.split("://")
        .nth(1)
        .and_then(|r| r.split('/').next())
        .is_some_and(|h| h.ends_with(".trycloudflare.com"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_tunnel_url() {
        let line = "2026-12-09T01:00:00Z INF |  https://rojo-gato-azul.trycloudflare.com                    |";
        assert_eq!(
            quick_url(line).as_deref(),
            Some("https://rojo-gato-azul.trycloudflare.com")
        );
        assert_eq!(
            quick_url("INF Requesting new quick Tunnel on trycloudflare.com..."),
            None
        );
        assert_eq!(
            quick_url("see https://www.cloudflare.com/website-terms/"),
            None
        );
        assert!(!is_quick_url("https://keys.ejemplo.com"));
    }

    #[test]
    fn digest() {
        let ok = "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert!(verify_digest(b"hello", ok).is_ok());
        assert!(verify_digest(b"hellO", ok).is_err());
        assert!(verify_digest(b"hello", "md5:abc").is_err());
    }
}
