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
    /// URL pública del túnel activo: la fija de `brevikey setup` o una temporal de Quick Tunnel.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Por qué no hay túnel público, si se intentó y falló o se cayó.
    #[serde(default)]
    pub tunnel_error: Option<String>,
}

impl ServerInfo {
    /// URL del endpoint MCP: la pública si hay túnel; si no, la local.
    pub fn url(&self) -> String {
        match &self.public_url {
            Some(u) => mcp_url(u),
            None => format!("http://{}/mcp", local(self.addr)),
        }
    }
}

/// ¿La URL apunta a esta máquina (localhost, loopback o 0.0.0.0)?
fn is_local(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', '?']).next().unwrap_or("");
    let host = match host.strip_prefix('[') {
        Some(h) => h.split(']').next().unwrap_or(""),
        None => host.rsplit_once(':').map_or(host, |(h, _)| h),
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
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
    /// `false` si la URL solo sirve en esta máquina (no hay túnel activo).
    pub public: bool,
    /// Motivo por el que el servidor encendido no tiene túnel público.
    pub tunnel_error: Option<String>,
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
            public: !is_local(base_url),
            tunnel_error: None,
        }
    }

    /// Aviso para el usuario si la URL no es fija o no sirve desde otras máquinas.
    pub fn warning(&self) -> Option<String> {
        if let Some(e) = &self.tunnel_error {
            Some(format!(
                "el servidor está encendido pero sin URL pública: {e}. Solo sirve en esta máquina."
            ))
        } else if !self.public {
            Some(
                "solo sirve en esta máquina. Enciende el servidor (botón «Servidor MCP» o \
                 `brevikey server on`) para obtener una URL pública."
                    .into(),
            )
        } else if crate::cloudflared::is_quick_url(&self.url) {
            Some(
                "esta URL es temporal (Quick Tunnel de Cloudflare): cambia cada vez que se \
                 enciende el servidor y habrá que volver a agregar el MCP. Es pública: guarda el \
                 comando como una contraseña. Para una URL fija configura tu dominio (Acceso remoto \
                 en la app o `brevikey setup --hostname keys.tu-dominio.com`)."
                    .into(),
            )
        } else {
            None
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

/// Conexión del servidor. Usa el servidor encendido si lo hay (su URL pública solo si el túnel
/// está activo: fija con dominio, temporal sin él); si está apagado, la URL de `brevikey setup`
/// o la local.
pub fn connection(
    token: &str,
    cloud: Option<&crate::cloudflare::CloudSetup>,
    running: Option<&ServerInfo>,
) -> Connection {
    let port = std::env::var("BREVIKEY_PORT").unwrap_or_else(|_| "7878".into());
    let base = match (running, cloud) {
        (Some(i), _) => i
            .public_url
            .clone()
            .unwrap_or_else(|| format!("http://{}", local(i.addr))),
        (None, Some(c)) => c.public_url(),
        (None, None) => format!("http://127.0.0.1:{port}"),
    };
    // Las cabeceras de Access solo aplican al dominio configurado.
    let cf = cloud
        .filter(|c| c.public_url() == base)
        .and_then(|c| c.cf_access());
    Connection {
        tunnel_error: running.and_then(|i| i.tunnel_error.clone()),
        ..Connection::new(&base, token, cf)
    }
}

/// [`connection`] leyendo token y configuración de la bóveda y el servidor encendido.
pub fn server_connection(vault: &mut crate::Vault) -> Result<Connection> {
    let token = vault.server_token()?;
    let cloud = vault.cloud_setup()?;
    Ok(connection(&token, cloud.as_ref(), running().as_ref()))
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

/// URL local para llegar a un servidor que escucha en `addr` (0.0.0.0 → loopback).
pub fn local_url(addr: SocketAddr) -> String {
    format!("http://{}", local(addr))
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

impl Announcement {
    /// Actualiza el túnel anunciado (p. ej. si se cayó).
    pub fn set_tunnel(&mut self, public_url: Option<String>, error: Option<String>) -> Result<()> {
        self.0.public_url = public_url;
        self.0.tunnel_error = error;
        std::fs::write(info_path(), serde_json::to_vec(&self.0)?)?;
        Ok(())
    }
}

/// Lo llama `serve` cuando ya escucha en `addr`.
pub fn announce(
    addr: SocketAddr,
    vault: &Path,
    public_url: Option<String>,
    tunnel_error: Option<String>,
) -> Result<Announcement> {
    let info = ServerInfo {
        pid: std::process::id(),
        addr,
        vault: vault.to_path_buf(),
        instance: instance_id().to_string(),
        public_url,
        tunnel_error,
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
        for local in [
            "http://127.0.0.1:7878/mcp",
            "http://[::1]:7878",
            "http://0.0.0.0:1",
            "http://localhost",
        ] {
            assert!(!Connection::new(local, "bk_x", None).public, "{local}");
        }
        assert!(Connection::new("https://localhost-keys.ejemplo.com", "bk_x", None).public);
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
        // Encendido sin túnel: muestra la URL local, no una pública que no responde.
        let token = v.server_token().unwrap();
        let cloud = v.cloud_setup().unwrap();
        let no_tunnel = ServerInfo {
            pid: 1,
            addr: "127.0.0.1:7878".parse().unwrap(),
            vault: "v".into(),
            instance: "x".into(),
            public_url: None,
            tunnel_error: None,
        };
        let c = connection(&token, cloud.as_ref(), Some(&no_tunnel));
        assert!(!c.public && c.url == "http://127.0.0.1:7878/mcp");
        assert!(!c.claude_command().contains("CF-Access"));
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
