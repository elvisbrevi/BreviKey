# BreviKey: full guide

Store encrypted secrets (API keys, passwords, tokens, usernames, IDs…) together with a
description of what each one is. Each value can be up to 4000 characters, with no minimum, and is
always treated as a secret: encrypted and hidden until you ask for it. Built for two kinds of user:

- **AI agents**: a CLI with JSON output, an **MCP** server and a ready-to-use **skill**.
- **Humans**: a desktop app built with **gpui**.

It is installed on **a single machine**, which acts as the server. Agents on other machines
connect over MCP with a token, with nothing to install. Backups go to **Cloudflare R2**
or **AWS S3**.

| Light mode | Dark mode |
|---|---|
| ![Detail](gui-detail.png) | ![Dark mode](gui-dark.png) |

The app follows your system theme (light or dark). The button next to "Lock" cycles between
system, light and dark, and remembers your choice.

![Backup](gui-backup.png)

## In 3 steps

On the server (the machine that stores the secrets):

```bash
cargo install --locked brevikey
brevikey init                                   # creates the vault
brevikey server on                              # starts the server and gives you the command
```

On each remote machine, paste the command `server on` printed (nothing else to install):

```bash
claude mcp add --scope user --transport http brevikey https://….trycloudflare.com/mcp --header "Authorization: Bearer bk_…"
```

Show the command again any time with `brevikey server command` or, in the desktop app, with the
**MCP server** button in the sidebar ("Copy command").

**Fixed or temporary URL?**

- **No domain** (the steps above): `server on` opens a Cloudflare Quick Tunnel, with no account
  and no setup. The URL (`*.trycloudflare.com`) **changes every time the server starts**, and you
  have to paste the command on the remote machines again. Cloudflare makes no availability
  guarantees for these tunnels and limits how many can be created in a row from the same IP.
- **With a domain on Cloudflare** (recommended): run
  `brevikey setup --hostname keys.your-domain.com` once. From then on the URL is **fixed and
  unique** to that server.

The command only changes if the URL changes or you revoke the `server` token.
To serve it locally only, without a tunnel: `BREVIKEY_NO_TUNNEL=1 brevikey server on`.

## Guided setup (recommended)

All you need is a Cloudflare account. You don't need an API token beforehand: the wizard creates
it after you sign in.

```bash
brevikey setup
```

1. Creates the vault and asks for the master password.
2. Opens Cloudflare in your browser to sign in and allow BreviKey to create its API token (turn on
   "API Tokens Write" under *Sensitive scopes*: Cloudflare leaves it off). Without
   a browser (a server over SSH) it shows the link instead: open it on any computer, and when it
   ends on a page that doesn't load, paste that page's address in the terminal. Then choose the token's name (`brevikey` by default); the
   wizard creates it with exactly the permissions needed. It only ever deletes tokens it created for
   this vault: the new one if the backups end up not using it, and (after asking) older ones the
   backups no longer use. Tokens you made yourself are never touched.
3. Pick a domain already on your account, add a new one (the wizard tells you which nameservers to
   set at your registrar) or go without a domain (temporary URL that changes on every start). With
   a domain, pick the subdomain (`keys.your-domain.com` by default) and the wizard creates:
   - an R2 bucket for backups (and uploads the first one; also without a domain),
   - a Cloudflare Tunnel pointing to `localhost:7878`,
   - the subdomain's DNS record,
4. Downloads `cloudflared` if you don't have it (checking its SHA-256 against the one GitHub publishes).

Then start the server with `brevikey server on` (it brings the tunnel up too): it shows you the
URL and the command for the remote machines. If you'd rather have a separate token per machine (so
you can revoke them individually), use `brevikey connect <name>`.

In the desktop app, the same wizard lives under **Remote access (Cloudflare)**. It opens
automatically when you create the vault.

| Wizard | Connecting an agent |
|---|---|
| ![Remote access](gui-remote-access.png) | ![MCP server](gui-mcp-server.png) |

For agents or scripts: `brevikey setup --cf-token … --hostname keys.your-domain.com`.
Use `--access` to also put Cloudflare Access (a Service Token) in front of the server: agents then
need its headers too, and of the apps that sign in only claude.ai can still connect. Use
`--local-only` to create only the vault.

## Repository layout

```
crates/brevikey-core   encrypted vault, tokens and backups (library)
crates/brevikey-cli    `brevikey` binary: CLI + MCP server (HTTP and stdio)
crates/brevikey-gui    `brevikey-gui` binary: desktop app (gpui / GPUI Kit)
skill/brevikey         agent skill (SKILL.md)
```

## Installation

The quickest route is to download the Linux, macOS or Windows binaries from
[Releases](https://github.com/elvisbrevi/BreviKey/releases) (GitHub shows the SHA-256 of every
file; `gh release download` verifies it on download).

Building from source requires a recent stable Rust (tested with 1.100).

```bash
cargo install --locked brevikey             # from crates.io: installs `brevikey`
cargo install --locked brevikey-gui         # from crates.io: the GUI (optional)
# or from source:
cargo install --path crates/brevikey-cli      # installs `brevikey`
cargo install --path crates/brevikey-gui      # installs `brevikey-gui` (optional)
```

If you previously installed from source when the package was called `brevikey-cli`, remove it
first with `cargo uninstall brevikey-cli` (or add `--force`).

On Linux the GUI needs the system graphics libraries:

```bash
sudo apt install libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev libvulkan-dev \
  libx11-xcb-dev libxcb1-dev libfontconfig-dev
```

## Quick start (CLI)

```bash
brevikey init                                   # creates the vault and asks for the master password
printf '%s' 'sk-…' | brevikey add OPENAI_API_KEY -d "OpenAI key for project X" --stdin
brevikey list                                   # name + description (no values)
brevikey list openai                            # filter
brevikey show OPENAI_API_KEY                    # everything, value included
brevikey get OPENAI_API_KEY                     # just the value (for $(...))
brevikey edit OPENAI_API_KEY -d "New description"
printf '%s' 'sk-new' | brevikey edit OPENAI_API_KEY --stdin
brevikey copy OPENAI_API_KEY                    # to the clipboard, cleared after 30 s
brevikey rm OPENAI_API_KEY
```

- `--json` on any command gives structured output (errors come out as `{"ok":false,"error":…}`).
- The master password is prompted for in the terminal or read from `BREVIKEY_PASSWORD`.
- The vault lives in the user's data directory (`brevikey where`). Change it with
  `BREVIKEY_HOME` or `--vault`.

## MCP server for agents

### On the same machine (stdio)

```bash
claude mcp add --scope user brevikey -e BREVIKEY_PASSWORD=… -- brevikey mcp
```

### From other machines (HTTP)

**Remote machines install nothing**: not BreviKey, not the skill, not `cloudflared`. They only
add the MCP server to their agent; the server tells the agent how to use the secrets.

On the server machine (the one holding the vault) you use the GUI or the CLI, and the MCP server
can be turned on or off from either (it's the same server):

```bash
brevikey server on                   # starts it in the background and shows the URL and command
brevikey server command              # shows the command again (plus the JSON for other clients)
brevikey server status               # is it running?
brevikey server off                  # stops it
brevikey connect laptop              # optional: a dedicated token for one machine
```

In the GUI it's the **MCP server on / off** button in the sidebar. It keeps running even if you
close or lock the app, until you turn it off. `brevikey serve` does the same in the foreground
(for systemd).

`connect` creates a token (`bk_…`) and prints the command ready for the other machine:

```bash
claude mcp add --scope user --transport http brevikey https://keys.your-domain.com/mcp \
  --header "Authorization: Bearer bk_…"
```

It also prints the `mcpServers` JSON for Cursor, Claude Desktop and other clients.

Tokens:

```bash
brevikey token create ci --scope read     # read = list and read; read-write = edit too
brevikey token list
brevikey token revoke laptop
```

MCP tools: `list_secrets`, `get_secret`, and with write permission `add_secret`,
`update_secret` and `delete_secret`.

### Connecting agents and apps

`brevikey server command` (or `brevikey connect <name>`, with a token per machine) starts with the
**URL** and then gives the setup for Claude Code, Codex, Gemini CLI, Antigravity and any client that
takes an `mcpServers` JSON (Cursor, Claude Desktop…).

**Apps that sign in** (claude.ai and ChatGPT, on web, desktop and mobile) only need the URL:

- claude.ai: *Settings → Connectors → Add custom connector*.
- ChatGPT: *Plugins → + → Add custom MCP server* (developer mode).

Click *Connect*: a BreviKey page asks for your **master password** and whether the app may only
read or also add and edit secrets. Each connection is a token named `<site> connector …` in
`brevikey token list`; revoke it there to disconnect that app.

The server is protected by its tokens: the master password to get one through the sign-in page
(one check at a time), and a 256-bit random token on every request. Installs set up before 0.6.0
with Cloudflare Access: run `brevikey setup` again to remove it, then connect your machines with
`brevikey server command`.

### Running it as a service (systemd)

`serve` needs the master password without a terminal. Store it in a file only your user can
read and create a user unit:

```bash
mkdir -p ~/.config/brevikey ~/.config/systemd/user
install -m 600 /dev/null ~/.config/brevikey/env
echo 'BREVIKEY_PASSWORD=your-password' > ~/.config/brevikey/env

cat > ~/.config/systemd/user/brevikey.service <<'UNIT'
[Unit]
Description=BreviKey (MCP server)
After=network-online.target

[Service]
EnvironmentFile=%h/.config/brevikey/env
ExecStart=%h/.cargo/bin/brevikey serve
Restart=on-failure

[Install]
WantedBy=default.target
UNIT

systemctl --user daemon-reload
systemctl --user enable --now brevikey
loginctl enable-linger "$USER"   # start without logging in
journalctl --user -u brevikey -f
```

`serve` also brings up the tunnel from `brevikey setup` and shuts down cleanly on SIGTERM. With
systemd, `brevikey server status` and the GUI button see it too; to keep it from starting again
at your next login, use `systemctl --user disable --now brevikey`.

### Exposing it outside your network by hand: Cloudflare Tunnel

`brevikey setup` does all of this for you. If you'd rather do it by hand:

Only the server machine installs `cloudflared`; clients install nothing.

```bash
# Quick test (temporary *.trycloudflare.com URL that changes on every start)
cloudflared tunnel --url http://localhost:7878

# Permanent use with your domain
cloudflared tunnel login
cloudflared tunnel create brevikey
cloudflared tunnel route dns brevikey keys.your-domain.com
cloudflared tunnel run --url http://localhost:7878 brevikey
```

**Extra layer with Cloudflare Access (optional).** In Zero Trust, create a *Service Token* and an
Access application for `keys.your-domain.com` with a *Service Auth* policy that requires it.
Clients just send two extra headers:

```bash
brevikey connect laptop --url https://keys.your-domain.com \
  --cf-access-id <CLIENT_ID>.access --cf-access-secret <CLIENT_SECRET>
```

Don't use Access's interactive login (email/Google): it would require a browser or
`cloudflared` on every client.

> Cloudflare terminates HTTPS on its network, so the values an agent reads pass through it
> decrypted. The vault on disk and the backups remain end-to-end encrypted.
> If you'd rather nothing leave your private network, use Tailscale (it must be installed on every client).

## Agent skill (optional)

You don't need it to use BreviKey over MCP: the server already gives the agent its instructions.
It's for agents running on the server machine that use the CLI. Copy `skill/brevikey` to your
agent's skills folder, for example `~/.claude/skills/brevikey`. It explains how to discover, read
and store secrets with the CLI or MCP without exposing values.

## Cloud backups

```bash
brevikey backup config r2 --account-id <ID> --bucket <BUCKET> --access-key-id <KEY>
# (prompts for the Secret Access Key without echoing it)
# or AWS S3:
brevikey backup config s3 --region us-east-1 --bucket <BUCKET> --access-key-id <KEY>
brevikey backup now          # uploads vault-<date>.bkv and updates latest.bkv
brevikey backup list
brevikey backup restore      # restores the latest (keeps the previous vault as .prev)
```

On a new machine, with no vault:

```bash
brevikey backup restore r2 --account-id … --bucket … --access-key-id … --secret-access-key …
brevikey backup restore s3 --region … --bucket … --access-key-id … --secret-access-key …
```

With a backup configured, `brevikey serve` uploads one automatically every 60 minutes if the
vault changed (`--backup-every <minutes>`, `0` disables it). In the GUI, the "Cloud backup"
button does the same as these commands.

## Security

- The master password goes through **Argon2id** (64 MiB, 3 iterations) and the derived key
  encrypts a random 256-bit data key.
- The whole vault (names, descriptions, values, tokens and backup credentials) is encrypted with
  **XChaCha20-Poly1305** in a single file, written atomically with `0600` permissions.
- Only the SHA-256 hash of agent tokens is stored, inside the encrypted vault. An invalid token
  waits 500 ms before responding, to slow down brute force.
- The HTTP server rejects requests with an `Origin` header (protection against DNS rebinding
  from browsers) unless you pass `--allow-browser-origins`.
- Backups upload the already-encrypted file.
- The CLI, the server and the GUI can use the vault at the same time: every operation re-reads
  it under a file lock.

## Development

```bash
cargo test                       # core + CLI + MCP
cargo build -p brevikey-gui      # GUI (not among the default members)
```
