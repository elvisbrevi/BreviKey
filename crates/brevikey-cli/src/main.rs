mod mcp;
mod oauth;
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

/// BreviKey: encrypted texts with descriptions, for humans and AI agents.
///
/// The master password is prompted for interactively or read from the
/// BREVIKEY_PASSWORD environment variable.
#[derive(Parser)]
#[command(name = "brevikey", version, about, long_about = None)]
struct Cli {
    /// Path to the vault file (defaults to the user's data directory).
    #[arg(long, global = true, env = "BREVIKEY_VAULT")]
    vault: Option<PathBuf>,

    /// JSON output (recommended for agents).
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new vault.
    Init,
    /// Add an encrypted text with its description.
    Add {
        /// Unique name, e.g. OPENAI_API_KEY.
        name: String,
        /// Description of what it is.
        #[arg(short, long, default_value = "")]
        description: String,
        /// Value to encrypt, up to 4000 characters (if not given, it's read from stdin or prompted for, hidden).
        #[arg(short, long)]
        value: Option<String>,
        /// Read the whole value from stdin (up to 4000 characters).
        #[arg(long, conflicts_with = "value")]
        stdin: bool,
    },
    /// List secrets (without values).
    #[command(alias = "ls")]
    List {
        /// Filter by text in the name or description.
        query: Option<String>,
    },
    /// Print a secret's decrypted value.
    Get { name: String },
    /// Show name, description, value and dates.
    Show { name: String },
    /// Edit name, description and/or value.
    Edit {
        name: String,
        #[arg(long)]
        new_name: Option<String>,
        #[arg(short, long)]
        description: Option<String>,
        #[arg(short, long)]
        value: Option<String>,
        /// Read the new value from stdin.
        #[arg(long, conflicts_with = "value")]
        stdin: bool,
    },
    /// Delete a secret.
    #[command(alias = "delete")]
    Rm {
        name: String,
        /// Don't ask for confirmation.
        #[arg(short, long)]
        yes: bool,
    },
    /// Copy the value to the clipboard.
    Copy {
        name: String,
        /// Clear the clipboard after N seconds (0 = don't clear).
        #[arg(long, default_value_t = 30)]
        clear_after: u64,
    },
    /// Manage access tokens for remote agents.
    #[command(subcommand)]
    Token(TokenCmd),
    /// Create a token and show how to connect an agent over MCP.
    Connect {
        /// Name of the device or agent.
        name: String,
        /// Public URL of the server (defaults to the one configured with `brevikey setup`).
        #[arg(long)]
        url: Option<String>,
        #[arg(long, default_value = "read-write")]
        scope: Scope,
        /// Client ID of a Cloudflare Access Service Token (optional).
        #[arg(long, env = "CF_ACCESS_CLIENT_ID", requires = "cf_access_secret")]
        cf_access_id: Option<String>,
        /// Client Secret of the Cloudflare Access Service Token (optional).
        #[arg(
            long,
            env = "CF_ACCESS_CLIENT_SECRET",
            hide_env_values = true,
            requires = "cf_access_id"
        )]
        cf_access_secret: Option<String>,
    },
    /// Run the MCP server over HTTP in the foreground (for systemd); `server on` runs it in
    /// the background.
    Serve {
        #[arg(long, default_value = "127.0.0.1", env = "BREVIKEY_HOST")]
        host: String,
        /// Local port (defaults to the one configured with `brevikey setup`, or 7878).
        #[arg(long, env = "BREVIKEY_PORT")]
        port: Option<u16>,
        /// Accept requests with an Origin header (browser-based MCP clients).
        #[arg(long)]
        allow_browser_origins: bool,
        /// Don't start any tunnel: neither the `brevikey setup` one nor a Quick Tunnel (local only).
        /// Also applies to `server on` with BREVIKEY_NO_TUNNEL=1.
        #[arg(long, env = "BREVIKEY_NO_TUNNEL", value_parser = clap::builder::FalseyValueParser::new())]
        no_tunnel: bool,
        /// Minutes between automatic backups (only if something changed and a backup is
        /// configured). 0 turns them off.
        #[arg(long, default_value_t = 60, env = "BREVIKEY_BACKUP_EVERY",
              value_parser = clap::value_parser!(u64).range(0..=7 * 24 * 60))]
        backup_every: u64,
    },
    /// Guided wizard: creates the vault and sets up Cloudflare (R2, tunnel, DNS and Access).
    Setup(setup::SetupArgs),
    /// MCP server over stdio (for agents on this same machine).
    Mcp,
    /// Turn on, turn off or check the background MCP server (the same one the GUI uses).
    #[command(subcommand)]
    Server(ServerCmd),
    /// Cloud backups.
    #[command(subcommand)]
    Backup(BackupCmd),
    /// Change the master password.
    Passwd,
    /// Show the vault path.
    Where,
}

#[derive(Subcommand)]
enum ServerCmd {
    /// Turn it on in the background with the `serve` settings (asks for the password).
    On,
    /// Turn it off.
    Off,
    /// Show whether it's on and its URL.
    Status,
    /// Show the command (and JSON config) to add the MCP server on another machine.
    Command,
}

#[derive(Subcommand)]
enum TokenCmd {
    /// Create a token (shown only once).
    Create {
        name: String,
        #[arg(long, default_value = "read-write")]
        scope: Scope,
    },
    /// List tokens.
    List,
    /// Revoke a token by name or id.
    Revoke { name: String },
}

#[derive(Subcommand)]
enum BackupCmd {
    /// Configure the backup provider.
    #[command(subcommand)]
    Config(BackupProvider),
    /// Show the current configuration (without credentials).
    Status,
    /// Upload an encrypted backup now.
    Now,
    /// List available backups.
    List,
    /// Restore a backup (the most recent one by default).
    Restore {
        /// Object name (e.g. vault-20261208T170000Z.bkv).
        key: Option<String>,
        #[arg(short, long)]
        yes: bool,
        /// Provider and credentials, to restore on a machine without a vault
        /// (`restore r2 --account-id …` or `restore s3 --region …`).
        #[command(subcommand)]
        from: Option<BackupProvider>,
    },
    /// Remove the backup configuration.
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
    /// If not given, it's prompted for (hidden).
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
    /// If not given, it's prompted for (hidden).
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
        .with_context(|| format!("missing --{name}"))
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
        bail!("no terminal to ask for the password; set BREVIKEY_PASSWORD");
    }
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}

pub(crate) fn new_password() -> Result<Zeroizing<String>> {
    if let Ok(p) = std::env::var("BREVIKEY_PASSWORD") {
        return Ok(Zeroizing::new(p));
    }
    let a = Zeroizing::new(rpassword::prompt_password("New master password: ")?);
    let b = Zeroizing::new(rpassword::prompt_password("Repeat the password: ")?);
    if *a != *b {
        bail!("the passwords don't match");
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
        // Strip a single trailing newline (typical of `echo`).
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

pub(crate) fn confirm(msg: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() {
        bail!("{msg}: use --yes to confirm in non-interactive mode");
    }
    eprint!("{msg} [y/N]: ");
    std::io::stderr().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(matches!(
        s.trim().to_lowercase().as_str(),
        "y" | "yes" | "s" | "si" | "sí"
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
            bail!("no vault at {}; run `brevikey init`", path.display());
        }
        let pw = password("Master password: ")?;
        Ok(Vault::unlock(&path, &pw)?)
    };

    match cli.cmd {
        Cmd::Where => println!("{}", path.display()),
        Cmd::Init => {
            if path.exists() {
                bail!("a vault already exists at {}", path.display());
            }
            let pw = new_password()?;
            Vault::init(&path, &pw)?;
            if j {
                print_json(&json!({"ok": true, "path": path}));
            } else {
                println!("Vault created at {}", path.display());
            }
        }
        Cmd::Add {
            name,
            description,
            value,
            stdin,
        } => {
            let mut v = open()?;
            let value = read_value(value, stdin, "Value (hidden): ")?.unwrap_or_default();
            let e = v.add(NewEntry {
                name,
                description,
                value,
            })?;
            if j {
                print_json(&json!({"ok": true, "id": e.id, "name": e.name}));
            } else {
                println!("Saved '{}' ({})", e.name, e.id);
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
                println!("(no secrets)");
            } else {
                let w = list
                    .iter()
                    .map(|e| e.name.chars().count())
                    .max()
                    .unwrap_or(4)
                    .max(4);
                println!("{:<12}  {:<w$}  DESCRIPTION", "ID", "NAME");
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
                println!("Name:         {}", e.name);
                println!("ID:           {}", e.id);
                println!("Description:  {}", e.description);
                println!("Created:      {}", e.created_at.to_rfc3339());
                println!("Updated:      {}", e.updated_at.to_rfc3339());
                println!("Value:\n{}", e.value);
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
                bail!("give at least --new-name, --description, --value or --stdin");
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
                println!("Updated '{}'", e.name);
            }
        }
        Cmd::Rm { name, yes } => {
            let mut v = open()?;
            let e = v.get(&name)?;
            if !yes && !confirm(&format!("Delete '{}'?", e.name))? {
                println!("Cancelled");
                return Ok(());
            }
            let s = v.remove(&e.id)?;
            if j {
                print_json(&json!({"ok": true, "deleted": s.name}));
            } else {
                println!("Deleted '{}'", s.name);
            }
        }
        Cmd::Copy { name, clear_after } => {
            let e = open()?.get(&name)?;
            let mut cb = arboard::Clipboard::new().context("couldn't open the clipboard")?;
            cb.set_text(e.value.clone()).context("couldn't copy")?;
            if j {
                print_json(&json!({"ok": true, "copied": e.name, "clear_after": clear_after}));
            } else {
                println!("Copied '{}' to the clipboard", e.name);
            }
            if clear_after > 0 {
                if !j {
                    eprintln!("Clearing in {clear_after} s (Ctrl+C to keep it)…");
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
                        println!("Token '{}' ({}) created. Save it, it won't be shown again:\n\n  {plain}\n", info.name, info.scope);
                    }
                }
                TokenCmd::List => {
                    let list = v.list_tokens()?;
                    if j {
                        print_json(&json!(list));
                    } else if list.is_empty() {
                        println!("(no tokens)");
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
                        println!("Token '{}' revoked", t.name);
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
            // Without --url, use the server's (running or configured), like `server command`.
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
                .context("invalid host/port")?;
            if !addr.ip().is_loopback() {
                eprintln!("Warning: listening on {addr} without TLS. Use it inside a trusted network or behind Cloudflare Tunnel.");
            }
            let rt = tokio::runtime::Runtime::new()?;
            // Port first: if it's taken, no tunnel is wasted (Cloudflare rate-limits them).
            let listener = rt.block_on(tokio::net::TcpListener::bind(addr))?;
            let local = brevikey_core::daemon::local_url(listener.local_addr()?);
            let mut closed = None;
            let (_tunnel, public_url, tunnel_error) = match (no_tunnel, cloud) {
                (false, Some(cloud)) => (
                    Some(setup::start_tunnel(&cloud)?),
                    Some(cloud.public_url()),
                    None,
                ),
                // No domain: Quick Tunnel. If it fails, the server is still available locally.
                (false, None) => match setup::start_quick_tunnel(&local) {
                    Ok((t, url, c)) => {
                        closed = Some(c);
                        (Some(t), Some(url), None)
                    }
                    Err(e) => {
                        eprintln!("Warning: no public tunnel ({e:#}); serving locally only.");
                        (None, None, Some(format!("{e:#}")))
                    }
                },
                (true, _) => (None, None, None),
            };
            let oauth_url = public_url.clone();
            let announced =
                std::sync::Arc::new(std::sync::Mutex::new(brevikey_core::daemon::announce(
                    listener.local_addr()?,
                    &path,
                    public_url,
                    tunnel_error,
                )?));
            // If the Quick Tunnel goes down, its URL won't come back: stop announcing it.
            if let Some(closed) = closed {
                let announced = announced.clone();
                std::thread::spawn(move || {
                    if let Ok(reason) = closed.recv() {
                        eprintln!("Warning: the Quick Tunnel closed ({reason}).");
                        let _ = announced.lock().unwrap_or_else(|p| p.into_inner()).set_tunnel(
                            None,
                            Some(format!(
                                "the temporary tunnel closed ({reason}); turn the server off and on again to get a new URL"
                            )),
                        );
                    }
                });
            }
            let state = server::AppState {
                handler: mcp::McpHandler::new(v),
                allow_browser_origins,
                public_url: oauth_url,
                codes: Default::default(),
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
                bail!("no vault at {}; run `brevikey init`", path.display());
            }
            let old = password("Current password: ")?;
            let mut v = Vault::unlock(&path, &old)?;
            let new = new_password_interactive()?;
            v.change_password(&old, &new)?;
            println!("Password changed");
        }
    }
    Ok(())
}

fn server_cmd(cmd: ServerCmd, path: &std::path::Path, j: bool) -> Result<()> {
    use brevikey_core::daemon;
    let unlock = || -> Result<Vault> {
        if !path.exists() {
            bail!("no vault at {}; run `brevikey init`", path.display());
        }
        let pw = password("Master password: ")?;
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
                    println!("MCP server on at {} (pid {})", i.url(), i.pid);
                    println!("Command for remote machines: `brevikey server command`");
                }
                None => println!("MCP server off (turn it on with `brevikey server on`)"),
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
                println!("The server is off: turn it on with `brevikey server on`.");
            }
        }
        ServerCmd::On => {
            let running = daemon::running();
            if let Some(info) = &running {
                if !daemon::serves(info, path) {
                    bail!(
                        "a server is already on for another vault ({}); turn it off with `brevikey server off`",
                        info.vault.display()
                    );
                }
                // With no way to ask for the password (scripts, systemd), just confirm the state.
                if std::env::var_os("BREVIKEY_PASSWORD").is_none()
                    && !std::io::stdin().is_terminal()
                {
                    report(Some(info));
                    return Ok(());
                }
            }
            if !path.exists() {
                bail!("no vault at {}; run `brevikey init`", path.display());
            }
            let pw = password("Master password: ")?;
            // Token and config before turning on: after that nothing can fail.
            let mut v = Vault::unlock(path, &pw)?;
            let token = v.server_token()?;
            let cloud = v.cloud_setup()?;
            drop(v);
            let info = match running {
                Some(info) => info,
                None => start_server(path, &pw)?,
            };
            let conn = daemon::connection(&token, cloud.as_ref(), Some(&info));
            // With a domain configured, the server must be using its fixed URL.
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
                    "codex": conn.codex_config(),
                    "gemini": conn.gemini_command(),
                    "antigravity": conn.antigravity_config(),
                    "config": conn.config(),
                    "restart_needed": restart,
                }));
                return Ok(());
            }
            println!("MCP server on (pid {}).", info.pid);
            if restart {
                println!(
                    "\nWarning: it was turned on before your domain was set up. To use the fixed URL:\n  \
                     brevikey server off && brevikey server on"
                );
            }
            setup::print_connection(&conn, None, false)?;
            println!("See it again anytime with `brevikey server command`.");
        }
    }
    Ok(())
}

/// Launches `brevikey serve` in the background and waits for it to respond.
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
    // Detached from this terminal: stays on after it's closed.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut child, 0);
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut child, 0x0000_0008 | 0x0000_0200); // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    let mut child = child.spawn().context("couldn't launch `brevikey serve`")?;
    // The tunnel may take a while to download cloudflared the first time.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        if let Some(info) = daemon::running() {
            return Ok(info);
        }
        if std::time::Instant::now() > deadline {
            // Don't kill it: that could orphan cloudflared. It's still starting.
            bail!(
                "the server still isn't responding after 120 s; it's still starting (check `brevikey server status` or {})",
                daemon::log_path().display()
            );
        }
        if child.try_wait()?.is_some() {
            let log = std::fs::read_to_string(daemon::log_path()).unwrap_or_default();
            let last = log.lines().rev().find(|l| !l.trim().is_empty());
            bail!(
                "the server didn't start: {}",
                last.unwrap_or("no details (check serve.log)")
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
}

fn new_password_interactive() -> Result<Zeroizing<String>> {
    let a = match std::env::var("BREVIKEY_NEW_PASSWORD") {
        Ok(p) => Zeroizing::new(p),
        Err(_) => {
            let a = Zeroizing::new(rpassword::prompt_password("New master password: ")?);
            let b = Zeroizing::new(rpassword::prompt_password("Repeat the password: ")?);
            if *a != *b {
                bail!("the passwords don't match");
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
            .context("no backup configured; use `brevikey backup config r2|s3 …`")?;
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
                println!("Backup configured: {cfg:?}. The credentials are stored encrypted inside the vault.");
            }
        }
        BackupCmd::Disable => {
            open()?.set_backup_config(None)?;
            println!("Backup turned off");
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
                    None => println!("No backup configured. Providers: Cloudflare R2 (`backup config r2`), AWS S3 (`backup config s3`)."),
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
                println!("Backup uploaded: {key}");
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
                let pw = password("Backup password: ")?;
                let n = brevikey_core::vault::verify_bytes(&bytes, &pw)?;
                if !yes
                    && !confirm(&format!(
                        "The backup has {n} secrets. Replace the current vault?"
                    ))?
                {
                    println!("Cancelled");
                    return Ok(());
                }
                v.replace_with(&bytes, &pw)?;
                println!(
                    "Restored ({n} secrets). The previous vault was kept at {}.prev",
                    path.display()
                );
            } else {
                let cfg = from
                    .context("no local vault: use `backup restore r2 --account-id …` or `backup restore s3 --region …`")?
                    .into_config()?;
                let bytes = BackupClient::new(&cfg)?.download(key.as_deref())?;
                let pw = password("Backup password: ")?;
                if path.exists() {
                    eprintln!("Now the password of the local vault that will be replaced.");
                    let mut v = open()?;
                    if !yes && !confirm("Replace the current vault?")? {
                        return Ok(());
                    }
                    v.replace_with(&bytes, &pw)?;
                } else {
                    brevikey_core::vault::restore_new(path, &bytes, &pw)?;
                }
                println!("Restored to {}", path.display());
            }
        }
    }
    Ok(())
}
