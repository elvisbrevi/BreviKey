//! Asistente `brevikey setup` y utilidades compartidas con `connect`/`serve`.

use std::io::{IsTerminal, Write};
use std::path::Path;
use std::process::Child;

use anyhow::{bail, Context, Result};
use brevikey_core::cloudflare::{self, CfApi, CloudSetup, SetupOptions, Zone};
use brevikey_core::daemon::Connection;
use brevikey_core::{cloudflared, BackupConfig, TokenInfo, Vault};
use serde_json::json;
use zeroize::Zeroizing;

use crate::{new_password, password, print_json};

#[derive(clap::Args)]
pub struct SetupArgs {
    /// Token de API de Cloudflare (si no se da, el asistente te ayuda a crearlo).
    #[arg(long, env = "CLOUDFLARE_API_TOKEN", hide_env_values = true)]
    cf_token: Option<String>,
    /// Nombre público completo, p. ej. keys.midominio.com.
    #[arg(long)]
    hostname: Option<String>,
    /// No proteger con Cloudflare Access (solo el token de BreviKey).
    #[arg(long)]
    no_access: bool,
    /// Solo crear la bóveda, sin configurar Cloudflare.
    #[arg(long)]
    local_only: bool,
    /// Bucket de R2 para los respaldos.
    #[arg(long, default_value = cloudflare::DEFAULT_BUCKET)]
    bucket: String,
    /// Puerto local del servidor MCP.
    #[arg(long, default_value_t = 7878)]
    port: u16,
    /// Crea también la conexión para un primer agente con este nombre.
    #[arg(long)]
    agent: Option<String>,
    /// No descargar cloudflared.
    #[arg(long)]
    no_download: bool,
}

fn step(n: u32, total: u32, msg: &str) {
    eprintln!("\n\x1b[1m[{n}/{total}] {msg}\x1b[0m");
}

fn ask(prompt: &str, default: Option<&str>) -> Result<String> {
    if !std::io::stdin().is_terminal() {
        return default
            .map(str::to_string)
            .with_context(|| format!("falta un dato en modo no interactivo: {prompt}"));
    }
    match default {
        Some(d) => eprint!("{prompt} [{d}]: "),
        None => eprint!("{prompt}: "),
    }
    std::io::stderr().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    let s = s.trim().to_string();
    Ok(if s.is_empty() {
        default.unwrap_or_default().to_string()
    } else {
        s
    })
}

fn open_browser(url: &str) -> bool {
    let r = if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).status()
    } else if cfg!(windows) {
        std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .status()
    } else {
        std::process::Command::new("xdg-open").arg(url).status()
    };
    r.map(|s| s.success()).unwrap_or(false)
}

fn choose_zone(zones: &[Zone], hostname: Option<&str>) -> Result<(Zone, String)> {
    if zones.is_empty() {
        bail!(
            "tu cuenta de Cloudflare no tiene dominios activos. Agrega uno en dash.cloudflare.com \
             o usa `brevikey setup --local-only` y `cloudflared tunnel --url http://localhost:7878` para una URL temporal"
        );
    }
    if let Some(h) = hostname {
        let z = zones
            .iter()
            .filter(|z| h == z.name || h.ends_with(&format!(".{}", z.name)))
            .max_by_key(|z| z.name.len())
            .with_context(|| format!("{h} no pertenece a ninguno de tus dominios"))?;
        return Ok((z.clone(), h.to_string()));
    }
    let zone = if zones.len() == 1 {
        eprintln!("Dominio: {}", zones[0].name);
        zones[0].clone()
    } else {
        for (i, z) in zones.iter().enumerate() {
            eprintln!("  {}) {}", i + 1, z.name);
        }
        let n: usize = ask("¿Qué dominio usamos?", Some("1"))?
            .parse()
            .context("número inválido")?;
        zones
            .get(n.wrapping_sub(1))
            .cloned()
            .context("opción fuera de rango")?
    };
    let sub = ask("Subdominio para BreviKey", Some("keys"))?;
    let host = if sub.is_empty() {
        zone.name.clone()
    } else {
        format!("{sub}.{}", zone.name)
    };
    Ok((zone, host))
}

pub fn run(args: SetupArgs, path: &Path, j: bool) -> Result<()> {
    let total = if args.local_only { 1 } else { 5 };

    // 1. Bóveda
    step(1, total, "Bóveda cifrada");
    let mut vault = if path.exists() {
        eprintln!("Ya existe una bóveda en {}", path.display());
        let pw = password("Contraseña maestra: ")?;
        Vault::unlock(path, &pw)?
    } else {
        eprintln!("Elige una contraseña maestra. No se puede recuperar si la olvidas.");
        let pw = new_password()?;
        let v = Vault::init(path, &pw)?;
        eprintln!("Bóveda creada en {}", path.display());
        v
    };
    if args.local_only {
        if j {
            print_json(&json!({"ok": true, "path": path}));
        } else {
            println!("\nListo. Prueba `brevikey add` o abre la app `brevikey-gui`.");
        }
        return Ok(());
    }

    // 2. Cuenta de Cloudflare
    step(2, total, "Conectar con tu cuenta de Cloudflare");
    let token = match args.cf_token {
        Some(t) => Zeroizing::new(t),
        None => {
            let url = cloudflare::token_template_url();
            eprintln!(
                "Vamos a crear un token con los permisos justos. Se abrirá Cloudflare en tu navegador:\n\
                 inicia sesión, revisa los permisos y pulsa «Continue to summary» → «Create Token».\n"
            );
            if !open_browser(&url) {
                eprintln!("Abre este enlace en tu navegador:\n\n  {url}\n");
            }
            if !std::io::stdin().is_terminal() {
                bail!("pasa el token con --cf-token o CLOUDFLARE_API_TOKEN en modo no interactivo");
            }
            Zeroizing::new(rpassword::prompt_password("Pega aquí el token creado: ")?)
        }
    };
    let api = CfApi::new(&token);
    api.verify().context("el token no es válido")?;
    let zones = api.zones()?;
    let (zone, hostname) = choose_zone(&zones, args.hostname.as_deref())?;

    // 3. Recursos en Cloudflare
    step(
        3,
        total,
        &format!("Configurando {hostname} (R2, túnel, DNS, Access)"),
    );
    let opts = SetupOptions {
        account_id: zone.account_id.clone(),
        zone,
        hostname: hostname.clone(),
        bucket: args.bucket,
        local_port: args.port,
        access: !args.no_access,
    };
    let res = api.run_setup(&opts, |m| eprintln!("  • {m}"))?;
    vault.set_cloud_setup(Some(res.cloud.clone()))?;
    let keep_s3 = matches!(vault.backup_config()?, Some(BackupConfig::AwsS3 { .. }));
    if keep_s3 {
        eprintln!("  • Se mantiene tu respaldo en AWS S3 (el bucket R2 queda creado sin usar)");
    }
    if let Some(b) = res.backup.filter(|_| !keep_s3) {
        vault.set_backup_config(Some(b.clone()))?;
        eprintln!("  • Respaldo en R2 configurado");
        match brevikey_core::backup::BackupClient::new(&b)
            .and_then(|c| c.upload(&vault.encrypted_bytes()?))
        {
            Ok(k) => eprintln!("  • Primer respaldo subido: {k}"),
            Err(e) => eprintln!(
                "  • Aviso: el primer respaldo falló ({e}); reinténtalo con `brevikey backup now`"
            ),
        }
    }

    // 4. cloudflared
    step(4, total, "Conector cloudflared");
    match cloudflared::find() {
        Some(p) => eprintln!("  • Encontrado en {}", p.display()),
        None if args.no_download => {
            eprintln!("  • No encontrado. Instálalo antes de `brevikey serve`.")
        }
        None => {
            eprintln!("  • Descargando cloudflared…");
            let p = cloudflared::ensure()?;
            eprintln!("  • Instalado en {}", p.display());
        }
    }

    // 5. Primer agente
    step(5, total, "Conectar un agente");
    let agent = match args.agent {
        Some(a) => Some(a),
        None if std::io::stdin().is_terminal() => {
            let a = ask(
                "Nombre del primer agente o máquina (Enter para omitir)",
                Some(""),
            )?;
            (!a.is_empty()).then_some(a)
        }
        None => None,
    };
    let url = res.cloud.public_url();
    let cf = res.cloud.cf_access();
    if let Some(name) = agent {
        let (info, plain) = vault.create_token(&name, brevikey_core::Scope::ReadWrite)?;
        print_connection(&Connection::new(&url, &plain, cf), Some((&info, &plain)), j)?;
    } else if j {
        print_json(&json!({"ok": true, "url": url}));
    }
    if !j {
        println!("\n✅ Todo listo. URL fija de este servidor: {url}/mcp");
        println!(
            "Enciéndelo con `brevikey server on`: te dará el comando para las máquinas remotas."
        );
    }
    Ok(())
}

/// Imprime cómo conectar un agente por MCP. Con `token`, avisa que es nuevo y no se repetirá.
pub fn print_connection(
    conn: &Connection,
    token: Option<(&TokenInfo, &str)>,
    j: bool,
) -> Result<()> {
    if j {
        let mut out = json!({
            "ok": true,
            "url": conn.url,
            "public": conn.public,
            "command": conn.claude_command(),
            "config": conn.config(),
        });
        if let Some((info, plain)) = token {
            out["token"] = json!(plain);
            out["info"] = json!(info);
        }
        print_json(&out);
        return Ok(());
    }
    if let Some((info, _)) = token {
        println!(
            "\nToken '{}' ({}) creado. No se volverá a mostrar.",
            info.name, info.scope
        );
    }
    println!(
        "\n{}, agrega el MCP a Claude Code con:\n",
        if conn.public {
            "En cada máquina remota"
        } else {
            "En esta máquina"
        }
    );
    println!("  {}\n", conn.claude_command());
    println!("Configuración JSON genérica (Cursor, Claude Desktop, etc.):\n");
    println!("{}\n", serde_json::to_string_pretty(&conn.config())?);
    if let Some(w) = conn.warning() {
        println!("Aviso: {w}\n");
    }
    Ok(())
}

/// Levanta un Quick Tunnel hacia `local_url` y espera su URL pública (hasta 30 s). El
/// receptor devuelto recibe el motivo si después cloudflared se cierra.
pub fn start_quick_tunnel(
    local_url: &str,
) -> Result<(TunnelGuard, String, std::sync::mpsc::Receiver<String>)> {
    use std::io::BufRead;
    let bin = cloudflared::ensure().context("no se pudo preparar cloudflared")?;
    let mut child = cloudflared::quick_command(&bin, local_url)?
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("no se pudo iniciar cloudflared")?;
    let stderr = child.stderr.take().expect("stderr con pipe");
    let guard = TunnelGuard(child);
    let (url_tx, url_rx) = std::sync::mpsc::channel();
    let (closed_tx, closed_rx) = std::sync::mpsc::channel();
    // Se sigue leyendo después de encontrar la URL: si nadie vacía la tubería, cloudflared se bloquea.
    std::thread::spawn(move || {
        let mut last = String::new();
        let mut found = false;
        for line in std::io::BufReader::new(stderr)
            .lines()
            .map_while(|l| l.ok())
        {
            if let Some(url) = cloudflared::quick_url(&line).filter(|_| !found) {
                found = true;
                let _ = url_tx.send(Ok(url));
            } else if !line.trim().is_empty() {
                last = line;
            }
        }
        if last.is_empty() {
            last = "cloudflared terminó sin dar detalles".into();
        }
        if found {
            let _ = closed_tx.send(last);
        } else {
            let _ = url_tx.send(Err(last));
        }
    });
    let url = match url_rx.recv_timeout(std::time::Duration::from_secs(30)) {
        Ok(Ok(url)) => url,
        Ok(Err(last)) => anyhow::bail!("cloudflared no pudo crear el Quick Tunnel: {last}"),
        Err(_) => anyhow::bail!("cloudflared no entregó una URL pública en 30 s"),
    };
    eprintln!("Quick Tunnel activo: {url}/mcp (cambia en cada encendido)");
    Ok((guard, url, closed_rx))
}

/// Proceso de cloudflared que se cierra al soltarlo.
pub struct TunnelGuard(Child);

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn start_tunnel(cloud: &CloudSetup) -> Result<TunnelGuard> {
    let bin = cloudflared::ensure().context("no se pudo preparar cloudflared")?;
    let child = cloudflared::run_command(&bin, &cloud.tunnel_token)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context("no se pudo iniciar cloudflared")?;
    eprintln!("Cloudflare Tunnel activo: {}/mcp", cloud.public_url());
    Ok(TunnelGuard(child))
}
