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

use crate::{confirm, new_password, password, print_json};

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
    // Over SSH or without a graphical session there's no browser in front of the user,
    // and xdg-open could start a text browser that hangs the terminal.
    let env = |k| std::env::var_os(k).is_some();
    if env("SSH_CONNECTION")
        || (cfg!(all(unix, not(target_os = "macos"))) && !env("DISPLAY") && !env("WAYLAND_DISPLAY"))
    {
        return false;
    }
    let mut cmd = if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else if cfg!(windows) {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "start", ""]);
        c
    } else {
        std::process::Command::new("xdg-open")
    };
    cmd.arg(url)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Waits in the background for the browser to come back from the login and
/// sends the requested path (`/callback?code=…`).
fn listen_for_login() -> std::sync::mpsc::Receiver<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    let addr = cloudflare::OAUTH_REDIRECT
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or_default();
    // Port taken: the user pastes the address instead.
    if let Ok(listener) = std::net::TcpListener::bind(addr) {
        std::thread::spawn(move || {
            for mut conn in listener.incoming().flatten() {
                let mut buf = [0u8; 4096];
                let n = std::io::Read::read(&mut conn, &mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let Some(path) = req.split_whitespace().nth(1) else {
                    continue;
                };
                if !path.starts_with("/callback") {
                    continue;
                }
                let page = "<!doctype html><meta charset=utf-8><title>BreviKey</title>\
                            <h1>Done</h1><p>Go back to the terminal and press Enter.</p>";
                let _ = write!(
                    conn,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                    page.len()
                );
                eprintln!("\n  ✓ Signed in. Press Enter to continue.");
                let _ = tx.send(path.to_string());
                return;
            }
        });
    }
    rx
}

/// Signs in to Cloudflare in the browser. Returns a short-lived token.
fn cloudflare_login() -> Result<Zeroizing<String>> {
    let login = cloudflare::OAuthLogin::new();
    let rx = listen_for_login();
    if open_browser(&login.url) {
        eprintln!(
            "Sign in to Cloudflare in the browser that just opened and allow BreviKey to create its API token."
        );
    } else {
        eprintln!(
            "Open this link in a browser, sign in to Cloudflare and allow BreviKey to create its API token:\n\n  {}\n\n\
             If it ends on a page that doesn't load, copy that page's address and paste it here.",
            login.url
        );
    }
    let redirect = loop {
        let line = ask("Address (or Enter once signed in)", None)?;
        if !line.is_empty() {
            break line;
        }
        if let Ok(path) = rx.try_recv() {
            break path;
        }
        eprintln!("The browser hasn't come back yet.");
    };
    Ok(login.finish(&redirect)?)
}

/// Creates the API token BreviKey keeps (backups and setup), replacing an old one with the same name.
fn create_api_token(login: &CfApi) -> Result<Zeroizing<String>> {
    loop {
        let name = ask("Name of the API token to create", Some("brevikey"))?;
        let old = login.tokens_named(&name)?;
        if !old.is_empty()
            && !confirm(&format!(
                "You already have a token named \"{name}\". Replace it?"
            ))?
        {
            continue;
        }
        let token = login.create_token(&name)?;
        for id in old {
            if let Err(e) = login.delete_token(&id) {
                eprintln!(
                    "  • Warning: couldn't delete the old token ({e}); delete it in the dashboard"
                );
            }
        }
        eprintln!("  • Token \"{name}\" created");
        return Ok(token);
    }
}

fn choose_account(api: &CfApi) -> Result<String> {
    let accounts = api.accounts()?;
    match accounts.len() {
        0 => bail!("the token can't see any Cloudflare account"),
        1 => Ok(accounts[0].id.clone()),
        _ => {
            for (i, a) in accounts.iter().enumerate() {
                eprintln!("  {}) {}", i + 1, a.name);
            }
            let n: usize = ask("Which account?", Some("1"))?
                .parse()
                .context("invalid number")?;
            Ok(accounts
                .get(n.wrapping_sub(1))
                .context("option out of range")?
                .id
                .clone())
        }
    }
}

/// Picks the domain: one on the account, a new one or none (temporary URL).
/// Returns the zone and the full hostname. `login` creates new domains.
fn choose_domain(
    api: &CfApi,
    login: Option<&CfApi>,
    hostname: Option<&str>,
) -> Result<Option<(Zone, String)>> {
    let zones = api.zones()?;
    if let Some(h) = hostname {
        let z = zones
            .iter()
            .filter(|z| h == z.name || h.ends_with(&format!(".{}", z.name)))
            .max_by_key(|z| z.name.len())
            .with_context(|| format!("{h} doesn't belong to any of your domains"))?;
        return Ok(Some((z.clone(), h.to_string())));
    }
    for (i, z) in zones.iter().enumerate() {
        eprintln!("  {}) {}", i + 1, z.name);
    }
    eprintln!("  n) Add a domain you own to Cloudflare");
    eprintln!("  0) No domain: temporary URL that changes every time the server starts");
    let choice = ask(
        "Which domain should BreviKey use?",
        Some(if zones.is_empty() { "0" } else { "1" }),
    )?;
    let zone = match choice.as_str() {
        "0" => return Ok(None),
        "n" | "N" => {
            let name = ask("Domain (e.g. mydomain.com)", None)?;
            let account = choose_account(api)?;
            let (zone, ns) = login
                .unwrap_or(api)
                .create_zone(&account, &name)
                .context("couldn't add the domain")?;
            eprintln!(
                "  • {name} added. At your registrar, change its nameservers to:\n      {}\n    \
                 BreviKey will answer there once Cloudflare activates it (usually minutes, up to 24 h).",
                ns.join("\n      ")
            );
            zone
        }
        n => zones
            .get(
                n.parse::<usize>()
                    .context("invalid option")?
                    .wrapping_sub(1),
            )
            .cloned()
            .context("option out of range")?,
    };
    let sub = ask("Subdomain for BreviKey", Some("keys"))?;
    let host = if sub.is_empty() {
        zone.name.clone()
    } else {
        format!("{sub}.{}", zone.name)
    };
    Ok(Some((zone, host)))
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
    let (token, login) = match args.cf_token {
        Some(t) => (Zeroizing::new(t), None),
        None => {
            if !std::io::stdin().is_terminal() {
                bail!("pass the token with --cf-token or CLOUDFLARE_API_TOKEN in non-interactive mode");
            }
            let login = CfApi::new(&cloudflare_login()?);
            (create_api_token(&login)?, Some(login))
        }
    };
    let api = CfApi::new(&token);
    let token_id = api.verify().context("the token isn't valid")?;

    // 3. Domain and Cloudflare resources
    step(3, total, "Domain");
    let (cloud, backup) = match choose_domain(&api, login.as_ref(), args.hostname.as_deref())? {
        Some((zone, hostname)) => {
            eprintln!("Setting up {hostname} (R2, tunnel, DNS, Access)");
            let opts = SetupOptions {
                account_id: zone.account_id.clone(),
                zone,
                hostname,
                bucket: args.bucket,
                local_port: args.port,
                access: !args.no_access,
            };
            let res = api.run_setup(&opts, |m| eprintln!("  • {m}"))?;
            (Some(res.cloud), res.backup)
        }
        None => {
            let account = choose_account(&api)?;
            eprintln!("  • Creating R2 bucket \"{}\"…", args.bucket);
            let backup = api
                .setup_backup(&account, &args.bucket, &token_id)
                .inspect_err(|e| {
                    eprintln!("  • Warning: couldn't set up R2 ({e}). You can configure it later.")
                })
                .ok();
            (None, backup)
        }
    };
    vault.set_cloud_setup(cloud.clone())?;
    let keep_s3 = matches!(vault.backup_config()?, Some(BackupConfig::AwsS3 { .. }));
    if keep_s3 {
        eprintln!("  • Keeping your AWS S3 backup (the R2 bucket is created but unused)");
    }
    if let Some(b) = backup.filter(|_| !keep_s3) {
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
    let Some(cloud) = cloud else {
        if j {
            print_json(&json!({"ok": true, "url": null}));
        } else {
            println!(
                "\n✅ All set. Without a domain the URL changes every time the server starts:\n\
                 turn it on with `brevikey server on` and it will give you the command for remote machines."
            );
        }
        return Ok(());
    };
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
    let url = cloud.public_url();
    let cf = cloud.cf_access();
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
