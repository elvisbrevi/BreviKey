//! Localiza o descarga `cloudflared`, el conector de Cloudflare Tunnel.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::error::{Error, Result};

const RELEASES: &str = "https://github.com/cloudflare/cloudflared/releases/latest/download";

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
    let bytes = agent
        .get(&format!("{RELEASES}/{name}"))
        .call()
        .map_err(|e| Error::Cloud(format!("descargando cloudflared: {e}")))?
        .body_mut()
        .with_config()
        .limit(200 * 1024 * 1024)
        .read_to_vec()
        .map_err(|e| Error::Cloud(format!("descargando cloudflared: {e}")))?;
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

/// Comando para correr el túnel. El token va por variable de entorno para que
/// no aparezca en la lista de procesos.
pub fn run_command(bin: &Path, tunnel_token: &str) -> Command {
    let mut c = Command::new(bin);
    c.args(["tunnel", "--no-autoupdate", "run"])
        .env("TUNNEL_TOKEN", tunnel_token);
    c
}
