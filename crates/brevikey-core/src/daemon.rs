//! Estado del servidor MCP en segundo plano (`brevikey serve`), compartido por CLI y GUI:
//! `serve` anuncia su pid y dirección en `server.json`; cualquiera puede consultarlo o apagarlo.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ServerInfo {
    pub pid: u32,
    pub addr: SocketAddr,
}

impl ServerInfo {
    /// URL local del endpoint MCP.
    pub fn url(&self) -> String {
        format!("http://{}/mcp", local(self.addr))
    }
}

fn info_path() -> PathBuf {
    crate::paths::home_dir().join("server.json")
}

/// Registro de errores del servidor lanzado en segundo plano.
pub fn log_path() -> PathBuf {
    crate::paths::home_dir().join("serve.log")
}

/// Para consultar un servidor que escucha en 0.0.0.0 / :: se usa el loopback.
fn local(addr: SocketAddr) -> SocketAddr {
    let mut a = addr;
    if a.ip().is_unspecified() {
        a.set_ip(if a.is_ipv4() {
            [127, 0, 0, 1].into()
        } else {
            std::net::Ipv6Addr::LOCALHOST.into()
        });
    }
    a
}

/// Mientras vive, el servidor figura como encendido. Al soltarlo se borra el anuncio.
pub struct Announcement(ServerInfo);

impl Drop for Announcement {
    fn drop(&mut self) {
        if read().as_ref() == Some(&self.0) {
            let _ = std::fs::remove_file(info_path());
        }
    }
}

/// Lo llama `serve` cuando ya escucha en `addr`.
pub fn announce(addr: SocketAddr) -> Result<Announcement> {
    let info = ServerInfo {
        pid: std::process::id(),
        addr,
    };
    std::fs::create_dir_all(crate::paths::home_dir())?;
    std::fs::write(info_path(), serde_json::to_vec(&info)?)?;
    Ok(Announcement(info))
}

fn read() -> Option<ServerInfo> {
    serde_json::from_slice(&std::fs::read(info_path()).ok()?).ok()
}

/// El servidor encendido, comprobado contra su `/health` (debe responder con el mismo pid,
/// así un anuncio viejo de un proceso que murió no cuenta).
pub fn running() -> Option<ServerInfo> {
    let info = read()?;
    // Sin proxy: es una petición a la propia máquina.
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(2)))
        .proxy(None)
        .build()
        .into();
    let body = agent
        .get(format!("http://{}/health", local(info.addr)))
        .call()
        .ok()?
        .body_mut()
        .read_to_string()
        .ok()?;
    let v: serde_json::Value = serde_json::from_str(&body).ok()?;
    (v["name"] == "brevikey" && v["pid"] == info.pid).then_some(info)
}

/// Apaga el servidor encendido. Devuelve `false` si no había ninguno.
pub fn stop() -> Result<bool> {
    let Some(info) = running() else {
        let _ = std::fs::remove_file(info_path());
        return Ok(false);
    };
    let pid = info.pid.to_string();
    // Unix: SIGTERM para que cierre también cloudflared. Windows: mata el árbol (incluye el túnel).
    #[cfg(unix)]
    let status = std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status();
    #[cfg(windows)]
    let status = std::process::Command::new("taskkill")
        .args(["/PID", &pid, "/T", "/F"])
        .status();
    status.map_err(|e| Error::Invalid(format!("no se pudo detener el servidor: {e}")))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while running().is_some() {
        if Instant::now() > deadline {
            return Err(Error::Invalid(format!(
                "el servidor (pid {pid}) no se detuvo en 10 s"
            )));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let _ = std::fs::remove_file(info_path());
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_addr() {
        assert_eq!(
            local("0.0.0.0:7878".parse().unwrap()).to_string(),
            "127.0.0.1:7878"
        );
        assert_eq!(
            local("192.168.1.5:80".parse().unwrap()).to_string(),
            "192.168.1.5:80"
        );
    }
}
