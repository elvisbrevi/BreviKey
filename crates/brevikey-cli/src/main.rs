mod mcp;
mod server;
mod setup;

use std::io::{IsTerminal, Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use brevikey_core::{
    backup::BackupClient, paths, BackupConfig, EntryUpdate, NewEntry, Scope, Vault,
};
use clap::{Parser, Subcommand};
use serde_json::json;
use zeroize::Zeroizing;

/// BreviKey: textos cifrados con descripción, para humanos y agentes de IA.
///
/// La contraseña maestra se pide de forma interactiva o se lee de la variable
/// de entorno BREVIKEY_PASSWORD.
#[derive(Parser)]
#[command(name = "brevikey", version, about, long_about = None)]
struct Cli {
    /// Ruta del archivo de la bóveda (por defecto en el directorio de datos del usuario).
    #[arg(long, global = true, env = "BREVIKEY_VAULT")]
    vault: Option<PathBuf>,

    /// Salida en JSON (recomendado para agentes).
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Crea una bóveda nueva.
    Init,
    /// Agrega un texto cifrado con su descripción.
    Add {
        /// Nombre único, p. ej. OPENAI_API_KEY.
        name: String,
        /// Descripción de lo que es.
        #[arg(short, long, default_value = "")]
        description: String,
        /// Valor a cifrar, hasta 200 caracteres (si no se da, se lee de stdin o se pide oculto).
        #[arg(short, long)]
        value: Option<String>,
        /// Lee el valor completo desde stdin (hasta 200 caracteres).
        #[arg(long, conflicts_with = "value")]
        stdin: bool,
    },
    /// Lista los secretos (sin valores).
    #[command(alias = "ls")]
    List {
        /// Filtra por texto en nombre o descripción.
        query: Option<String>,
    },
    /// Imprime el valor descifrado de un secreto.
    Get { name: String },
    /// Muestra nombre, descripción, valor y fechas.
    Show { name: String },
    /// Edita nombre, descripción y/o valor.
    Edit {
        name: String,
        #[arg(long)]
        new_name: Option<String>,
        #[arg(short, long)]
        description: Option<String>,
        #[arg(short, long)]
        value: Option<String>,
        /// Lee el nuevo valor desde stdin.
        #[arg(long, conflicts_with = "value")]
        stdin: bool,
    },
    /// Elimina un secreto.
    #[command(alias = "delete")]
    Rm {
        name: String,
        /// No pedir confirmación.
        #[arg(short, long)]
        yes: bool,
    },
    /// Copia el valor al portapapeles.
    Copy {
        name: String,
        /// Limpia el portapapeles tras N segundos (0 = no limpiar).
        #[arg(long, default_value_t = 30)]
        clear_after: u64,
    },
    /// Gestiona tokens de acceso para agentes remotos.
    #[command(subcommand)]
    Token(TokenCmd),
    /// Crea un token y muestra cómo conectar un agente por MCP.
    Connect {
        /// Nombre del dispositivo o agente.
        name: String,
        /// URL pública del servidor (por defecto, la configurada con `brevikey setup`).
        #[arg(long)]
        url: Option<String>,
        #[arg(long, default_value = "read-write")]
        scope: Scope,
        /// Client ID de un Service Token de Cloudflare Access (opcional).
        #[arg(long, env = "CF_ACCESS_CLIENT_ID", requires = "cf_access_secret")]
        cf_access_id: Option<String>,
        /// Client Secret del Service Token de Cloudflare Access (opcional).
        #[arg(
            long,
            env = "CF_ACCESS_CLIENT_SECRET",
            hide_env_values = true,
            requires = "cf_access_id"
        )]
        cf_access_secret: Option<String>,
    },
    /// Corre el servidor MCP por HTTP en primer plano (para systemd); `server on` lo deja en
    /// segundo plano.
    Serve {
        #[arg(long, default_value = "127.0.0.1", env = "BREVIKEY_HOST")]
        host: String,
        /// Puerto local (por defecto el configurado con `brevikey setup`, o 7878).
        #[arg(long, env = "BREVIKEY_PORT")]
        port: Option<u16>,
        /// Acepta peticiones con cabecera Origin (clientes MCP en navegador).
        #[arg(long)]
        allow_browser_origins: bool,
        /// No levantar ningún túnel: ni el de `brevikey setup` ni el Quick Tunnel (solo local).
        /// También vale para `server on` con BREVIKEY_NO_TUNNEL=1.
        #[arg(long, env = "BREVIKEY_NO_TUNNEL", value_parser = clap::builder::FalseyValueParser::new())]
        no_tunnel: bool,
        /// Minutos entre respaldos automáticos (solo si hubo cambios y hay respaldo
        /// configurado). 0 los desactiva.
        #[arg(long, default_value_t = 60, env = "BREVIKEY_BACKUP_EVERY",
              value_parser = clap::value_parser!(u64).range(0..=7 * 24 * 60))]
        backup_every: u64,
    },
    /// Asistente guiado: crea la bóveda y configura Cloudflare (R2, túnel, DNS y Access).
    Setup(setup::SetupArgs),
    /// Servidor MCP por stdio (para agentes en esta misma máquina).
    Mcp,
    /// Enciende, apaga o consulta el servidor MCP en segundo plano (el mismo que la GUI).
    #[command(subcommand)]
    Server(ServerCmd),
    /// Respaldos en la nube.
    #[command(subcommand)]
    Backup(BackupCmd),
    /// Cambia la contraseña maestra.
    Passwd,
    /// Muestra la ruta de la bóveda.
    Where,
}

#[derive(Subcommand)]
enum ServerCmd {
    /// Lo enciende en segundo plano con la configuración de `serve` (pide la contraseña).
    On,
    /// Lo apaga.
    Off,
    /// Muestra si está encendido y su URL.
    Status,
    /// Muestra el comando (y la configuración JSON) para agregar el MCP en otra máquina.
    Command,
}

#[derive(Subcommand)]
enum TokenCmd {
    /// Crea un token (se muestra una sola vez).
    Create {
        name: String,
        #[arg(long, default_value = "read-write")]
        scope: Scope,
    },
    /// Lista los tokens.
    List,
    /// Revoca un token por nombre o id.
    Revoke { name: String },
}

#[derive(Subcommand)]
enum BackupCmd {
    /// Configura el proveedor de respaldo.
    #[command(subcommand)]
    Config(BackupProvider),
    /// Muestra la configuración actual (sin credenciales).
    Status,
    /// Sube un respaldo cifrado ahora.
    Now,
    /// Lista los respaldos disponibles.
    List,
    /// Restaura un respaldo (por defecto el más reciente).
    Restore {
        /// Nombre del objeto (p. ej. vault-20261208T170000Z.bkv).
        key: Option<String>,
        #[arg(short, long)]
        yes: bool,
        /// Proveedor y credenciales, para restaurar en una máquina sin bóveda
        /// (`restore r2 --account-id …` o `restore s3 --region …`).
        #[command(subcommand)]
        from: Option<BackupProvider>,
    },
    /// Quita la configuración de respaldo.
    Disable,
}

#[derive(Subcommand)]
enum BackupProvider {
    /// Cloudflare R2.
    R2(R2Args),
    /// AWS S3.
    S3(S3Args),
}

#[derive(clap::Args, Clone)]
struct R2Args {
    #[arg(long = "account-id", env = "R2_ACCOUNT_ID")]
    account_id: Option<String>,
    #[arg(long, env = "R2_BUCKET")]
    bucket: Option<String>,
    #[arg(long = "access-key-id", env = "R2_ACCESS_KEY_ID")]
    access_key_id: Option<String>,
    /// Si no se da, se pide de forma oculta.
    #[arg(
        long = "secret-access-key",
        env = "R2_SECRET_ACCESS_KEY",
        hide_env_values = true
    )]
    secret_access_key: Option<String>,
    #[arg(long, default_value = "brevikey/")]
    prefix: String,
}

#[derive(clap::Args, Clone)]
struct S3Args {
    #[arg(long, env = "AWS_REGION")]
    region: Option<String>,
    #[arg(long, env = "S3_BUCKET")]
    bucket: Option<String>,
    #[arg(long = "access-key-id", env = "AWS_ACCESS_KEY_ID")]
    access_key_id: Option<String>,
    /// Si no se da, se pide de forma oculta.
    #[arg(
        long = "secret-access-key",
        env = "AWS_SECRET_ACCESS_KEY",
        hide_env_values = true
    )]
    secret_access_key: Option<String>,
    #[arg(long, default_value = "brevikey/")]
    prefix: String,
}

fn req(v: Option<String>, name: &str) -> Result<String> {
    v.filter(|s| !s.is_empty())
        .with_context(|| format!("falta --{name}"))
}

impl BackupProvider {
    fn into_config(self) -> Result<BackupConfig> {
        match self {
            BackupProvider::R2(a) => a.into_config(),
            BackupProvider::S3(a) => a.into_config(),
        }
    }
}

impl S3Args {
    fn into_config(self) -> Result<BackupConfig> {
        let secret = match self.secret_access_key {
            Some(s) => s,
            None => rpassword::prompt_password("AWS Secret Access Key: ")?,
        };
        Ok(BackupConfig::AwsS3 {
            region: req(self.region, "region")?,
            bucket: req(self.bucket, "bucket")?,
            access_key_id: req(self.access_key_id, "access-key-id")?,
            secret_access_key: req(Some(secret), "secret-access-key")?,
            prefix: self.prefix,
        })
    }
}

impl R2Args {
    fn into_config(self) -> Result<BackupConfig> {
        let secret = match self.secret_access_key {
            Some(s) => s,
            None => rpassword::prompt_password("R2 Secret Access Key: ")?,
        };
        Ok(BackupConfig::CloudflareR2 {
            account_id: req(self.account_id, "account-id")?,
            bucket: req(self.bucket, "bucket")?,
            access_key_id: req(self.access_key_id, "access-key-id")?,
            secret_access_key: req(Some(secret), "secret-access-key")?,
            prefix: self.prefix,
        })
    }
}

pub(crate) fn password(prompt: &str) -> Result<Zeroizing<String>> {
    if let Ok(p) = std::env::var("BREVIKEY_PASSWORD") {
        return Ok(Zeroizing::new(p));
    }
    if !std::io::stdin().is_terminal() && !std::io::stderr().is_terminal() {
        bail!("no hay terminal para pedir la contraseña; define BREVIKEY_PASSWORD");
    }
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}

pub(crate) fn new_password() -> Result<Zeroizing<String>> {
    if let Ok(p) = std::env::var("BREVIKEY_PASSWORD") {
        return Ok(Zeroizing::new(p));
    }
    let a = Zeroizing::new(rpassword::prompt_password("Nueva contraseña maestra: ")?);
    let b = Zeroizing::new(rpassword::prompt_password("Repite la contraseña: ")?);
    if *a != *b {
        bail!("las contraseñas no coinciden");
    }
    Ok(a)
}

fn read_value(value: Option<String>, stdin: bool, prompt: &str) -> Result<Option<String>> {
    if let Some(v) = value {
        return Ok(Some(v));
    }
    if stdin || !std::io::stdin().is_terminal() {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        // Quita un único salto de línea final (típico de `echo`).
        if s.ends_with('\n') {
            s.pop();
            if s.ends_with('\r') {
                s.pop();
            }
        }
        return Ok(Some(s));
    }
    Ok(Some(rpassword::prompt_password(prompt)?))
}

fn confirm(msg: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() {
        bail!("{msg}: usa --yes para confirmar en modo no interactivo");
    }
    eprint!("{msg} [s/N]: ");
    std::io::stderr().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(matches!(
        s.trim().to_lowercase().as_str(),
        "s" | "si" | "sí" | "y" | "yes"
    ))
}

pub(crate) fn print_json(v: &serde_json::Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn main() {
    if let Err(e) = run() {
        let cli_json = std::env::args().any(|a| a == "--json");
        if cli_json {
            print_json(&json!({"ok": false, "error": format!("{e:#}")}));
        } else {
            eprintln!("error: {e:#}");
        }
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let path = cli.vault.clone().unwrap_or_else(paths::vault_path);
    let j = cli.json;
    let open = || -> Result<Vault> {
        if !path.exists() {
            bail!(
                "no hay bóveda en {}; ejecuta `brevikey init`",
                path.display()
            );
        }
        let pw = password("Contraseña maestra: ")?;
        Ok(Vault::unlock(&path, &pw)?)
    };

    match cli.cmd {
        Cmd::Where => println!("{}", path.display()),
        Cmd::Init => {
            if path.exists() {
                bail!("ya existe una bóveda en {}", path.display());
            }
            let pw = new_password()?;
            Vault::init(&path, &pw)?;
            if j {
                print_json(&json!({"ok": true, "path": path}));
            } else {
                println!("Bóveda creada en {}", path.display());
            }
        }
        Cmd::Add {
            name,
            description,
            value,
            stdin,
        } => {
            let mut v = open()?;
            let value = read_value(value, stdin, "Valor (oculto): ")?.unwrap_or_default();
            let e = v.add(NewEntry {
                name,
                description,
                value,
            })?;
            if j {
                print_json(&json!({"ok": true, "id": e.id, "name": e.name}));
            } else {
                println!("Guardado '{}' ({})", e.name, e.id);
            }
        }
        Cmd::List { query } => {
            let mut v = open()?;
            let list = match query {
                Some(q) => v.search(&q)?,
                None => v.list()?,
            };
            if j {
                print_json(&json!(list));
            } else if list.is_empty() {
                println!("(sin secretos)");
            } else {
                let w = list
                    .iter()
                    .map(|e| e.name.chars().count())
                    .max()
                    .unwrap_or(4)
                    .max(6);
                println!("{:<12}  {:<w$}  DESCRIPCIÓN", "ID", "NOMBRE");
                for e in list {
                    println!("{:<12}  {:<w$}  {}", e.id, e.name, e.description);
                }
            }
        }
        Cmd::Get { name } => {
            let e = open()?.get(&name)?;
            if j {
                print_json(
                    &json!({"id": e.id, "name": e.name, "description": e.description, "value": e.value}),
                );
            } else {
                print!("{}", e.value);
                if std::io::stdout().is_terminal() {
                    println!();
                }
            }
        }
        Cmd::Show { name } => {
            let e = open()?.get(&name)?;
            if j {
                print_json(
                    &json!({"id": e.id, "name": e.name, "description": e.description, "value": e.value,
                    "created_at": e.created_at, "updated_at": e.updated_at}),
                );
            } else {
                println!("Nombre:       {}", e.name);
                println!("ID:           {}", e.id);
                println!("Descripción:  {}", e.description);
                println!("Creado:       {}", e.created_at.to_rfc3339());
                println!("Actualizado:  {}", e.updated_at.to_rfc3339());
                println!("Valor:\n{}", e.value);
            }
        }
        Cmd::Edit {
            name,
            new_name,
            description,
            value,
            stdin,
        } => {
            let mut v = open()?;
            let value = if value.is_some() || stdin {
                read_value(value, stdin, "")?
            } else {
                None
            };
            if new_name.is_none() && description.is_none() && value.is_none() {
                bail!("indica al menos --new-name, --description, --value o --stdin");
            }
            let e = v.update(
                &name,
                EntryUpdate {
                    name: new_name,
                    description,
                    value,
                },
            )?;
            if j {
                print_json(&json!({"ok": true, "id": e.id, "name": e.name}));
            } else {
                println!("Actualizado '{}'", e.name);
            }
        }
        Cmd::Rm { name, yes } => {
            let mut v = open()?;
            let e = v.get(&name)?;
            if !yes && !confirm(&format!("¿Eliminar '{}'?", e.name))? {
                println!("Cancelado");
                return Ok(());
            }
            let s = v.remove(&e.id)?;
            if j {
                print_json(&json!({"ok": true, "deleted": s.name}));
            } else {
                println!("Eliminado '{}'", s.name);
            }
        }
        Cmd::Copy { name, clear_after } => {
            let e = open()?.get(&name)?;
            let mut cb = arboard::Clipboard::new().context("no se pudo abrir el portapapeles")?;
            cb.set_text(e.value.clone()).context("no se pudo copiar")?;
            if j {
                print_json(&json!({"ok": true, "copied": e.name, "clear_after": clear_after}));
            } else {
                println!("Copiado '{}' al portapapeles", e.name);
            }
            if clear_after > 0 {
                if !j {
                    eprintln!("Se limpiará en {clear_after} s (Ctrl+C para dejarlo)…");
                }
                std::thread::sleep(std::time::Duration::from_secs(clear_after));
                if cb.get_text().ok().as_deref() == Some(e.value.as_str()) {
                    let _ = cb.set_text(String::new());
                }
            }
        }
        Cmd::Token(t) => {
            let mut v = open()?;
            match t {
                TokenCmd::Create { name, scope } => {
                    let (info, plain) = v.create_token(&name, scope)?;
                    if j {
                        print_json(&json!({"ok": true, "token": plain, "info": info}));
                    } else {
                        println!("Token '{}' ({}) creado. Guárdalo, no se volverá a mostrar:\n\n  {plain}\n", info.name, info.scope);
                    }
                }
                TokenCmd::List => {
                    let list = v.list_tokens()?;
                    if j {
                        print_json(&json!(list));
                    } else if list.is_empty() {
                        println!("(sin tokens)");
                    } else {
                        for t in list {
                            println!(
                                "{:<12}  {:<20}  {:<10}  {}",
                                t.id,
                                t.name,
                                t.scope.to_string(),
                                t.created_at.to_rfc3339()
                            );
                        }
                    }
                }
                TokenCmd::Revoke { name } => {
                    let t = v.revoke_token(&name)?;
                    if j {
                        print_json(&json!({"ok": true, "revoked": t}));
                    } else {
                        println!("Token '{}' revocado", t.name);
                    }
                }
            }
        }
        Cmd::Connect {
            name,
            url,
            scope,
            cf_access_id,
            cf_access_secret,
        } => {
            let mut v = open()?;
            let cloud = v.cloud_setup()?;
            let cf = match (cf_access_id, cf_access_secret) {
                (Some(i), Some(s)) => Some((i, s)),
                _ => cloud.as_ref().and_then(|c| c.cf_access()),
            };
            let (info, plain) = v.create_token(&name, scope)?;
            // Sin --url se usa la del servidor (encendido o configurado), como `server command`.
            let conn = match url {
                Some(url) => brevikey_core::daemon::Connection::new(&url, &plain, cf),
                None => brevikey_core::daemon::connection(
                    &plain,
                    cloud.as_ref(),
                    brevikey_core::daemon::running().as_ref(),
                ),
            };
            setup::print_connection(&conn, Some((&info, &plain)), j)?;
        }
        Cmd::Setup(args) => setup::run(args, &path, j)?,
        Cmd::Serve {
            host,
            port,
            allow_browser_origins,
            no_tunnel,
            backup_every,
        } => {
            let mut v = open()?;
            let cloud = v.cloud_setup()?;
            let port = port
                .or(cloud.as_ref().map(|c| c.local_port))
                .unwrap_or(7878);
            let addr: SocketAddr = format!("{host}:{port}")
                .parse()
                .context("host/puerto inválidos")?;
            if !addr.ip().is_loopback() {
                eprintln!("Aviso: escuchando en {addr} sin TLS. Úsalo dentro de una red de confianza o detrás de Cloudflare Tunnel.");
            }
            let rt = tokio::runtime::Runtime::new()?;
            // Primero el puerto: si está ocupado no se gasta un túnel (Cloudflare los limita).
            let listener = rt.block_on(tokio::net::TcpListener::bind(addr))?;
            let local = brevikey_core::daemon::local_url(listener.local_addr()?);
            let mut closed = None;
            let (_tunnel, public_url, tunnel_error) = match (no_tunnel, cloud) {
                (false, Some(cloud)) => (
                    Some(setup::start_tunnel(&cloud)?),
                    Some(cloud.public_url()),
                    None,
                ),
                // Sin dominio: Quick Tunnel. Si falla, el servidor sigue disponible en local.
                (false, None) => match setup::start_quick_tunnel(&local) {
                    Ok((t, url, c)) => {
                        closed = Some(c);
                        (Some(t), Some(url), None)
                    }
                    Err(e) => {
                        eprintln!("Aviso: sin túnel público ({e:#}); solo se atiende en local.");
                        (None, None, Some(format!("{e:#}")))
                    }
                },
                (true, _) => (None, None, None),
            };
            let announced =
                std::sync::Arc::new(std::sync::Mutex::new(brevikey_core::daemon::announce(
                    listener.local_addr()?,
                    &path,
                    public_url,
                    tunnel_error,
                )?));
            // Si el Quick Tunnel se cae, su URL no vuelve: se deja de anunciar.
            if let Some(closed) = closed {
                let announced = announced.clone();
                std::thread::spawn(move || {
                    if let Ok(reason) = closed.recv() {
                        eprintln!("Aviso: el Quick Tunnel se cerró ({reason}).");
                        let _ = announced.lock().unwrap_or_else(|p| p.into_inner()).set_tunnel(
                            None,
                            Some(format!(
                                "el túnel temporal se cerró ({reason}); apaga y enciende el servidor para obtener una URL nueva"
                            )),
                        );
                    }
                });
            }
            let state = server::AppState {
                handler: mcp::McpHandler::new(v),
                allow_browser_origins,
            };
            if backup_every > 0 {
                rt.spawn(server::auto_backup(
                    state.handler.vault.clone(),
                    std::time::Duration::from_secs(backup_every * 60),
                ));
            }
            rt.block_on(server::serve_http(state, listener))?;
        }
        Cmd::Mcp => {
            let v = open()?;
            tokio::runtime::Runtime::new()?
                .block_on(server::serve_stdio(mcp::McpHandler::new(v)))?;
        }
        Cmd::Server(c) => server_cmd(c, &path, j)?,
        Cmd::Backup(b) => backup(b, &path, j, open)?,
        Cmd::Passwd => {
            if !path.exists() {
                bail!(
                    "no hay bóveda en {}; ejecuta `brevikey init`",
                    path.display()
                );
            }
            let old = password("Contraseña actual: ")?;
            let mut v = Vault::unlock(&path, &old)?;
            let new = new_password_interactive()?;
            v.change_password(&old, &new)?;
            println!("Contraseña cambiada");
        }
    }
    Ok(())
}

fn server_cmd(cmd: ServerCmd, path: &std::path::Path, j: bool) -> Result<()> {
    use brevikey_core::daemon;
    let unlock = || -> Result<Vault> {
        if !path.exists() {
            bail!(
                "no hay bóveda en {}; ejecuta `brevikey init`",
                path.display()
            );
        }
        let pw = password("Contraseña maestra: ")?;
        Ok(Vault::unlock(path, &pw)?)
    };
    let report = |info: Option<&daemon::ServerInfo>| {
        if j {
            print_json(&json!({
                "running": info.is_some(),
                "url": info.map(|i| i.url()),
                "pid": info.map(|i| i.pid),
            }));
        } else {
            match info {
                Some(i) => {
                    println!("Servidor MCP encendido en {} (pid {})", i.url(), i.pid);
                    println!("Comando para las máquinas remotas: `brevikey server command`");
                }
                None => println!("Servidor MCP apagado (enciéndelo con `brevikey server on`)"),
            }
        }
    };
    match cmd {
        ServerCmd::Status => report(daemon::running().as_ref()),
        ServerCmd::Off => {
            daemon::stop()?;
            report(None);
        }
        ServerCmd::Command => {
            let mut v = unlock()?;
            let conn = daemon::server_connection(&mut v)?;
            setup::print_connection(&conn, None, j)?;
            if !j && daemon::running().is_none() {
                println!("El servidor está apagado: enciéndelo con `brevikey server on`.");
            }
        }
        ServerCmd::On => {
            let running = daemon::running();
            if let Some(info) = &running {
                if !daemon::serves(info, path) {
                    bail!(
                        "ya hay un servidor encendido para otra bóveda ({}); apágalo con `brevikey server off`",
                        info.vault.display()
                    );
                }
                // Sin forma de pedir la contraseña (scripts, systemd) solo se confirma el estado.
                if std::env::var_os("BREVIKEY_PASSWORD").is_none()
                    && !std::io::stdin().is_terminal()
                {
                    report(Some(info));
                    return Ok(());
                }
            }
            if !path.exists() {
                bail!(
                    "no hay bóveda en {}; ejecuta `brevikey init`",
                    path.display()
                );
            }
            let pw = password("Contraseña maestra: ")?;
            // Token y configuración antes de encender: después ya nada puede fallar.
            let mut v = Vault::unlock(path, &pw)?;
            let token = v.server_token()?;
            let cloud = v.cloud_setup()?;
            drop(v);
            let info = match running {
                Some(info) => info,
                None => start_server(path, &pw)?,
            };
            let conn = daemon::connection(&token, cloud.as_ref(), Some(&info));
            // Con dominio configurado, el servidor debe estar usando su URL fija.
            let restart = cloud
                .as_ref()
                .is_some_and(|c| info.public_url.as_deref() != Some(c.public_url().as_str()));
            if j {
                print_json(&json!({
                    "running": true,
                    "url": conn.url,
                    "public": conn.public,
                    "pid": info.pid,
                    "command": conn.claude_command(),
                    "config": conn.config(),
                    "restart_needed": restart,
                }));
                return Ok(());
            }
            println!("Servidor MCP encendido (pid {}).", info.pid);
            if restart {
                println!(
                    "\nAviso: se encendió antes de configurar tu dominio. Para usar la URL fija:\n  \
                     brevikey server off && brevikey server on"
                );
            }
            setup::print_connection(&conn, None, false)?;
            println!("Vuelve a verlo cuando quieras con `brevikey server command`.");
        }
    }
    Ok(())
}

/// Lanza `brevikey serve` en segundo plano y espera a que responda.
fn start_server(path: &std::path::Path, pw: &str) -> Result<brevikey_core::daemon::ServerInfo> {
    use brevikey_core::daemon;
    std::fs::create_dir_all(paths::home_dir())?;
    let log = std::fs::File::create(daemon::log_path())?;
    let mut child = std::process::Command::new(std::env::current_exe()?);
    child
        .arg("--vault")
        .arg(path)
        .arg("serve")
        .env("BREVIKEY_PASSWORD", pw)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(log);
    // Desligado de esta terminal: sigue encendido al cerrarla.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut child, 0);
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut child, 0x0000_0008 | 0x0000_0200); // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    let mut child = child
        .spawn()
        .context("no se pudo lanzar `brevikey serve`")?;
    // El túnel puede tardar en descargar cloudflared la primera vez.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        if let Some(info) = daemon::running() {
            return Ok(info);
        }
        if std::time::Instant::now() > deadline {
            // No se mata: podría dejar huérfano a cloudflared. Sigue arrancando.
            bail!(
                "el servidor aún no responde tras 120 s; sigue arrancando (revisa `brevikey server status` o {})",
                daemon::log_path().display()
            );
        }
        if child.try_wait()?.is_some() {
            let log = std::fs::read_to_string(daemon::log_path()).unwrap_or_default();
            let last = log.lines().rev().find(|l| !l.trim().is_empty());
            bail!(
                "el servidor no arrancó: {}",
                last.unwrap_or("sin detalles (revisa serve.log)")
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
}

fn new_password_interactive() -> Result<Zeroizing<String>> {
    let a = match std::env::var("BREVIKEY_NEW_PASSWORD") {
        Ok(p) => Zeroizing::new(p),
        Err(_) => {
            let a = Zeroizing::new(rpassword::prompt_password("Nueva contraseña maestra: ")?);
            let b = Zeroizing::new(rpassword::prompt_password("Repite la contraseña: ")?);
            if *a != *b {
                bail!("las contraseñas no coinciden");
            }
            a
        }
    };
    Ok(a)
}

fn backup(
    cmd: BackupCmd,
    path: &std::path::Path,
    j: bool,
    open: impl Fn() -> Result<Vault>,
) -> Result<()> {
    let client_for = |v: &mut Vault| -> Result<BackupClient> {
        let cfg = v
            .backup_config()?
            .context("no hay respaldo configurado; usa `brevikey backup config r2|s3 …`")?;
        Ok(BackupClient::new(&cfg)?)
    };
    match cmd {
        BackupCmd::Config(provider) => {
            let mut v = open()?;
            let cfg = provider.into_config()?;
            v.set_backup_config(Some(cfg.clone()))?;
            if j {
                print_json(&json!({"ok": true}));
            } else {
                println!("Respaldo configurado: {cfg:?}. Las credenciales quedan cifradas dentro de la bóveda.");
            }
        }
        BackupCmd::Disable => {
            open()?.set_backup_config(None)?;
            println!("Respaldo desactivado");
        }
        BackupCmd::Status => {
            let cfg = open()?.backup_config()?;
            let desc = match &cfg {
                Some(BackupConfig::CloudflareR2 {
                    account_id,
                    bucket,
                    prefix,
                    ..
                }) => {
                    json!({"provider": "cloudflare_r2", "account_id": account_id, "bucket": bucket, "prefix": prefix})
                }
                Some(BackupConfig::AwsS3 {
                    region,
                    bucket,
                    prefix,
                    ..
                }) => {
                    json!({"provider": "aws_s3", "region": region, "bucket": bucket, "prefix": prefix})
                }
                None => json!(null),
            };
            if j {
                print_json(
                    &json!({"backup": desc, "providers": brevikey_core::backup::PROVIDERS.iter()
                    .map(|(id, label, ok)| json!({"id": id, "label": label, "available": ok})).collect::<Vec<_>>()}),
                );
            } else {
                match cfg {
                    Some(c) => println!("{c:?}"),
                    None => println!("Sin respaldo configurado. Proveedores: Cloudflare R2 (`backup config r2`), AWS S3 (`backup config s3`)."),
                }
            }
        }
        BackupCmd::Now => {
            let mut v = open()?;
            let client = client_for(&mut v)?;
            let key = client.upload(&v.encrypted_bytes()?)?;
            if j {
                print_json(&json!({"ok": true, "key": key}));
            } else {
                println!("Respaldo subido: {key}");
            }
        }
        BackupCmd::List => {
            let mut v = open()?;
            let list = client_for(&mut v)?.list()?;
            if j {
                print_json(&json!(list));
            } else {
                for o in list {
                    println!(
                        "{:<50}  {:>8}  {}",
                        o.key,
                        o.size.unwrap_or(0),
                        o.last_modified.unwrap_or_default()
                    );
                }
            }
        }
        BackupCmd::Restore { key, yes, from } => {
            if path.exists() && from.is_none() {
                let mut v = open()?;
                let client = client_for(&mut v)?;
                let bytes = client.download(key.as_deref())?;
                let pw = password("Contraseña del respaldo: ")?;
                let n = brevikey_core::vault::verify_bytes(&bytes, &pw)?;
                if !yes
                    && !confirm(&format!(
                        "El respaldo tiene {n} secretos. ¿Reemplazar la bóveda actual?"
                    ))?
                {
                    println!("Cancelado");
                    return Ok(());
                }
                v.replace_with(&bytes, &pw)?;
                println!(
                    "Restaurado ({n} secretos). La bóveda anterior quedó en {}.prev",
                    path.display()
                );
            } else {
                let cfg = from
                    .context("no hay bóveda local: usa `backup restore r2 --account-id …` o `backup restore s3 --region …`")?
                    .into_config()?;
                let bytes = BackupClient::new(&cfg)?.download(key.as_deref())?;
                let pw = password("Contraseña del respaldo: ")?;
                if path.exists() {
                    eprintln!("Ahora la contraseña de la bóveda local que se va a reemplazar.");
                    let mut v = open()?;
                    if !yes && !confirm("¿Reemplazar la bóveda actual?")? {
                        return Ok(());
                    }
                    v.replace_with(&bytes, &pw)?;
                } else {
                    brevikey_core::vault::restore_new(path, &bytes, &pw)?;
                }
                println!("Restaurado en {}", path.display());
            }
        }
    }
    Ok(())
}
