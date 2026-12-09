//! The `brevikey setup` wizard and helpers shared with `connect`/`serve`.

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
    /// Cloudflare API token (if not given, the wizard helps you create one).
    #[arg(long, env = "CLOUDFLARE_API_TOKEN", hide_env_values = true)]
    cf_token: Option<String>,
    /// Full public hostname, e.g. keys.mydomain.com.
    #[arg(long)]
    hostname: Option<String>,
    /// Don't protect with Cloudflare Access (BreviKey token only).
    #[arg(long)]
    no_access: bool,
    /// Only create the vault, without setting up Cloudflare.
    #[arg(long)]
    local_only: bool,
    /// R2 bucket for backups.
    #[arg(long, default_value = cloudflare::DEFAULT_BUCKET)]
    bucket: String,
    /// Local port of the MCP server.
    #[arg(long, default_value_t = 7878)]
    port: u16,
    /// Also create the connection for a first agent with this name.
    #[arg(long)]
    agent: Option<String>,
    /// Don't download cloudflared.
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
            .with_context(|| format!("missing input in non-interactive mode: {prompt}"));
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
            "your Cloudflare account has no active domains. Add one at dash.cloudflare.com \
             or use `brevikey setup --local-only` and `cloudflared tunnel --url http://localhost:7878` for a temporary URL"
        );
    }
    if let Some(h) = hostname {
        let z = zones
            .iter()
            .filter(|z| h == z.name || h.ends_with(&format!(".{}", z.name)))
            .max_by_key(|z| z.name.len())
            .with_context(|| format!("{h} doesn't belong to any of your domains"))?;
        return Ok((z.clone(), h.to_string()));
    }
    let zone = if zones.len() == 1 {
        eprintln!("Domain: {}", zones[0].name);
        zones[0].clone()
    } else {
        for (i, z) in zones.iter().enumerate() {
            eprintln!("  {}) {}", i + 1, z.name);
        }
        let n: usize = ask("Which domain should we use?", Some("1"))?
            .parse()
            .context("invalid number")?;
        zones
            .get(n.wrapping_sub(1))
            .cloned()
            .context("option out of range")?
    };
    let sub = ask("Subdomain for BreviKey", Some("keys"))?;
    let host = if sub.is_empty() {
        zone.name.clone()
    } else {
        format!("{sub}.{}", zone.name)
    };
    Ok((zone, host))
}

pub fn run(args: SetupArgs, path: &Path, j: bool) -> Result<()> {
    let total = if args.local_only { 1 } else { 5 };

    // 1. Vault
    step(1, total, "Encrypted vault");
    let mut vault = if path.exists() {
        eprintln!("A vault already exists at {}", path.display());
        let pw = password("Master password: ")?;
        Vault::unlock(path, &pw)?
    } else {
        eprintln!("Choose a master password. It can't be recovered if you forget it.");
        let pw = new_password()?;
        let v = Vault::init(path, &pw)?;
        eprintln!("Vault created at {}", path.display());
        v
    };
    if args.local_only {
        if j {
            print_json(&json!({"ok": true, "path": path}));
        } else {
            println!("\nDone. Try `brevikey add` or open the `brevikey-gui` app.");
        }
        return Ok(());
    }

    // 2. Cloudflare account
    step(2, total, "Connect your Cloudflare account");
    let token = match args.cf_token {
        Some(t) => Zeroizing::new(t),
        None => {
            let url = cloudflare::token_template_url();
            eprintln!(
                "Let's create a token with just the permissions needed. Cloudflare will open in your browser:\n\
                 sign in, review the permissions and click \"Continue to summary\" → \"Create Token\".\n"
            );
            if !open_browser(&url) {
                eprintln!("Open this link in your browser:\n\n  {url}\n");
            }
            if !std::io::stdin().is_terminal() {
                bail!("pass the token with --cf-token or CLOUDFLARE_API_TOKEN in non-interactive mode");
            }
            Zeroizing::new(rpassword::prompt_password("Paste the token you created: ")?)
        }
    };
    let api = CfApi::new(&token);
    api.verify().context("the token isn't valid")?;
    let zones = api.zones()?;
    let (zone, hostname) = choose_zone(&zones, args.hostname.as_deref())?;

    // 3. Cloudflare resources
    step(
        3,
        total,
        &format!("Setting up {hostname} (R2, tunnel, DNS, Access)"),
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
        eprintln!("  • Keeping your AWS S3 backup (the R2 bucket is created but unused)");
    }
    if let Some(b) = res.backup.filter(|_| !keep_s3) {
        vault.set_backup_config(Some(b.clone()))?;
        eprintln!("  • R2 backup configured");
        match brevikey_core::backup::BackupClient::new(&b)
            .and_then(|c| c.upload(&vault.encrypted_bytes()?))
        {
            Ok(k) => eprintln!("  • First backup uploaded: {k}"),
            Err(e) => eprintln!(
                "  • Warning: the first backup failed ({e}); retry with `brevikey backup now`"
            ),
        }
    }

    // 4. cloudflared
    step(4, total, "cloudflared connector");
    match cloudflared::find() {
        Some(p) => eprintln!("  • Found at {}", p.display()),
        None if args.no_download => {
            eprintln!("  • Not found. Install it before `brevikey serve`.")
        }
        None => {
            eprintln!("  • Downloading cloudflared…");
            let p = cloudflared::ensure()?;
            eprintln!("  • Installed at {}", p.display());
        }
    }

    // 5. First agent
    step(5, total, "Connect an agent");
    let agent = match args.agent {
        Some(a) => Some(a),
        None if std::io::stdin().is_terminal() => {
            let a = ask(
                "Name of the first agent or machine (Enter to skip)",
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
        println!("\n✅ All set. This server's fixed URL: {url}/mcp");
        println!(
            "Turn it on with `brevikey server on`: it will give you the command for remote machines."
        );
    }
    Ok(())
}

/// Prints how to connect an agent over MCP. With `token`, notes that it's new and won't be shown again.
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
            "\nToken '{}' ({}) created. It won't be shown again.",
            info.name, info.scope
        );
    }
    println!(
        "\n{}, add the MCP server to Claude Code with:\n",
        if conn.public {
            "On each remote machine"
        } else {
            "On this machine"
        }
    );
    println!("  {}\n", conn.claude_command());
    println!("Generic JSON config (Cursor, Claude Desktop, etc.):\n");
    println!("{}\n", serde_json::to_string_pretty(&conn.config())?);
    if let Some(w) = conn.warning() {
        println!("Warning: {w}\n");
    }
    Ok(())
}

/// Starts a Quick Tunnel to `local_url` and waits for its public URL (up to 30 s). The
/// returned receiver gets the reason if cloudflared exits later.
pub fn start_quick_tunnel(
    local_url: &str,
) -> Result<(TunnelGuard, String, std::sync::mpsc::Receiver<String>)> {
    use std::io::BufRead;
    let bin = cloudflared::ensure().context("couldn't set up cloudflared")?;
    let mut child = cloudflared::quick_command(&bin, local_url)?
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("couldn't start cloudflared")?;
    let stderr = child.stderr.take().expect("piped stderr");
    let guard = TunnelGuard(child);
    let (url_tx, url_rx) = std::sync::mpsc::channel();
    let (closed_tx, closed_rx) = std::sync::mpsc::channel();
    // Keep reading after finding the URL: if nobody drains the pipe, cloudflared blocks.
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
            last = "cloudflared exited without details".into();
        }
        if found {
            let _ = closed_tx.send(last);
        } else {
            let _ = url_tx.send(Err(last));
        }
    });
    let url = match url_rx.recv_timeout(std::time::Duration::from_secs(30)) {
        Ok(Ok(url)) => url,
        Ok(Err(last)) => anyhow::bail!("cloudflared couldn't create the Quick Tunnel: {last}"),
        Err(_) => anyhow::bail!("cloudflared didn't provide a public URL within 30 s"),
    };
    eprintln!("Quick Tunnel active: {url}/mcp (changes every time it's turned on)");
    Ok((guard, url, closed_rx))
}

/// A cloudflared process that is closed when dropped.
pub struct TunnelGuard(Child);

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn start_tunnel(cloud: &CloudSetup) -> Result<TunnelGuard> {
    let bin = cloudflared::ensure().context("couldn't set up cloudflared")?;
    let child = cloudflared::run_command(&bin, &cloud.tunnel_token)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context("couldn't start cloudflared")?;
    eprintln!("Cloudflare Tunnel active: {}/mcp", cloud.public_url());
    Ok(TunnelGuard(child))
}
