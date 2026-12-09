//! Estado del servidor MCP en segundo plano (`brevikey serve`), compartido por CLI y GUI:
//! `serve` anuncia su pid y dirección en `server.json`; cualquiera puede consultarlo o apagarlo.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ServerInfo {
    pub pid: u32,
    pub addr: SocketAddr,
    /// Bóveda que sirve.
    pub vault: PathBuf,
    /// Identificador aleatorio de este proceso; `/health` lo devuelve para confirmar que el
    /// anuncio no es de un proceso que ya murió (sin exponer datos de la máquina).
    pub instance: String,
    /// URL pública fija (la del túnel de `brevikey setup`), si la hay.
    #[serde(default)]
    pub public_url: Option<String>,
}

impl ServerInfo {
    /// URL del endpoint MCP: la pública fija si hay túnel; si no, la local.
    pub fn url(&self) -> String {
        match &self.public_url {
            Some(u) => mcp_url(u),
            None => format!("http://{}/mcp", local(self.addr)),
        }
    }
}

fn mcp_url(base: &str) -> String {
    format!(
        "{}/mcp",
        base.trim_end_matches('/').trim_end_matches("/mcp")
    )
}

/// Lo que un agente necesita para conectarse: URL y cabeceras.
#[derive(Clone, Debug)]
pub struct Connection {
    pub url: String,
    pub headers: Vec<(String, String)>,
    /// `false` si la URL solo sirve en esta máquina (no hay túnel configurado).
    pub public: bool,
}

impl Connection {
    pub fn new(base_url: &str, token: &str, cf_access: Option<(String, String)>) -> Self {
        let mut headers = vec![("Authorization".to_string(), format!("Bearer {token}"))];
        if let Some((id, secret)) = cf_access {
            headers.push(("CF-Access-Client-Id".into(), id));
            headers.push(("CF-Access-Client-Secret".into(), secret));
        }
        Self {
            url: mcp_url(base_url),
            headers,
            public: !base_url.contains("127.0.0.1") && !base_url.contains("localhost"),
        }
    }

    /// Comando para Claude Code en la máquina remota.
    pub fn claude_command(&self) -> String {
        let flags: String = self
            .headers
            .iter()
            .map(|(k, v)| format!(" --header \"{k}: {v}\""))
            .collect();
        format!(
            "claude mcp add --transport http brevikey {}{flags}",
            self.url
        )
    }

    /// Configuración `mcpServers` para otros clientes (Cursor, Claude Desktop…).
    pub fn config(&self) -> serde_json::Value {
        let headers: serde_json::Map<String, serde_json::Value> = self
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone().into()))
            .collect();
        serde_json::json!({"mcpServers": {"brevikey": {"type": "http", "url": self.url, "headers": headers}}})
    }
}

/// Conexión fija del servidor: URL pública de `brevikey setup` (o la local si no hay túnel)
/// y el token del servidor. Siempre devuelve lo mismo mientras no se revoque el token.
pub fn server_connection(vault: &mut crate::Vault) -> Result<Connection> {
    let token = vault.server_token()?;
    Ok(match vault.cloud_setup()? {
        Some(c) => {
            let cf = c
                .cf_access_client_id
                .clone()
                .zip(c.cf_access_client_secret.clone());
            Connection {
                public: true,
                ..Connection::new(&c.public_url(), &token, cf)
            }
        }
        None => {
            let port = std::env::var("BREVIKEY_PORT").unwrap_or_else(|_| "7878".into());
            let local = running()
                .map(|i| format!("http://{}", local(i.addr)))
                .unwrap_or_else(|| format!("http://127.0.0.1:{port}"));
            Connection {
                public: false,
                ..Connection::new(&local, &token, None)
            }
        }
    })
}

fn info_path() -> PathBuf {
    crate::paths::home_dir().join("server.json")
}

/// Registro de errores del servidor lanzado en segundo plano.
pub fn log_path() -> PathBuf {
    crate::paths::home_dir().join("serve.log")
}

/// Identificador aleatorio de este proceso (lo devuelve `/health`).
pub fn instance_id() -> &'static str {
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| {
        use rand::RngCore;
        let mut b = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut b);
        b.iter().map(|x| format!("{x:02x}")).collect()
    })
}

/// ¿`info` sirve la bóveda `vault`?
pub fn serves(info: &ServerInfo, vault: &Path) -> bool {
    let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    canon(&info.vault) == canon(vault)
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
pub fn announce(
    addr: SocketAddr,
    vault: &Path,
    public_url: Option<String>,
) -> Result<Announcement> {
    let info = ServerInfo {
        pid: std::process::id(),
        addr,
        vault: vault.to_path_buf(),
        instance: instance_id().to_string(),
        public_url,
    };
    std::fs::create_dir_all(crate::paths::home_dir())?;
    std::fs::write(info_path(), serde_json::to_vec(&info)?)?;
    Ok(Announcement(info))
}

fn read() -> Option<ServerInfo> {
    serde_json::from_slice(&std::fs::read(info_path()).ok()?).ok()
}

/// El servidor encendido, comprobado contra su `/health` (debe responder con el mismo
/// identificador, así un anuncio viejo de un proceso que murió no cuenta).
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
    (v["name"] == "brevikey" && v["instance"] == info.instance.as_str()).then_some(info)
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
    match status {
        Ok(s) if s.success() => {}
        Ok(s) => {
            return Err(Error::Invalid(format!(
                "no se pudo detener el servidor (pid {pid}): la señal falló ({s})"
            )))
        }
        Err(e) => {
            return Err(Error::Invalid(format!(
                "no se pudo detener el servidor (pid {pid}): {e}"
            )))
        }
    }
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
    fn connection_command() {
        let c = Connection::new(
            "https://keys.ejemplo.com",
            "bk_x",
            Some(("id.access".into(), "sec".into())),
        );
        assert!(c.public);
        assert_eq!(
            c.claude_command(),
            "claude mcp add --transport http brevikey https://keys.ejemplo.com/mcp \
             --header \"Authorization: Bearer bk_x\" --header \"CF-Access-Client-Id: id.access\" \
             --header \"CF-Access-Client-Secret: sec\""
        );
        assert_eq!(
            c.config()["mcpServers"]["brevikey"]["url"],
            "https://keys.ejemplo.com/mcp"
        );
        assert!(!Connection::new("http://127.0.0.1:7878/mcp", "bk_x", None).public);
    }

    #[test]
    fn server_connection_uses_fixed_hostname() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = crate::Vault::init_with_kdf(
            &dir.path().join("v.bkv"),
            "pw",
            crate::crypto::KdfParams::new_insecure_for_tests(),
        )
        .unwrap();
        v.set_cloud_setup(Some(crate::cloudflare::CloudSetup {
            account_id: "a".into(),
            zone_id: "z".into(),
            hostname: "keys.ejemplo.com".into(),
            tunnel_id: "t".into(),
            tunnel_token: "tt".into(),
            access_app_id: None,
            service_token_id: None,
            cf_access_client_id: Some("id.access".into()),
            cf_access_client_secret: Some("sec".into()),
            local_port: 7878,
        }))
        .unwrap();
        let a = server_connection(&mut v).unwrap();
        let b = server_connection(&mut v).unwrap();
        assert!(a.public);
        assert_eq!(a.url, "https://keys.ejemplo.com/mcp");
        // Mismo comando cada vez: la URL y el token no cambian.
        assert_eq!(a.claude_command(), b.claude_command());
        assert!(a.claude_command().contains("CF-Access-Client-Secret: sec"));
    }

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
