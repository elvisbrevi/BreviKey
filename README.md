<p align="center"><img src="site/public/logo.png" alt="" width="96"></p>

<h1 align="center">BreviKey</h1>

<p align="center"><b>Your secrets, for your AI agents.</b><br>
An encrypted vault on your server. Your agents use it from any machine with a single command.</p>

<p align="center">
  <a href="https://brevikey.elvisbrevi.cl">Website</a> ·
  <a href="https://crates.io/crates/brevikey">crates.io</a> ·
  <a href="https://github.com/elvisbrevi/BreviKey/releases">Downloads</a> ·
  <a href="https://github.com/elvisbrevi/BreviKey/blob/main/docs/GUIDE.md">Full guide</a>
</p>

<p align="center">
  <a href="https://brevikey.elvisbrevi.cl"><img src="https://raw.githubusercontent.com/elvisbrevi/BreviKey/main/docs/trailer.gif" alt="BreviKey trailer" width="720"></a>
</p>

## Get started in 30 seconds

On the server:

```bash
cargo install --locked brevikey
brevikey init          # creates the encrypted vault
brevikey server on     # starts the server and gives you the command
```

On each remote machine, paste the command `server on` gave you. Nothing else to install:

```bash
claude mcp add --scope user --transport http brevikey https://…/mcp --header "Authorization: Bearer bk_…"
```

From then on your agents ask for what they need (`list_secrets`, `get_secret`…) and
you never paste a key into a chat again.

## Why BreviKey

- **Zero install on remote machines.** Just add the MCP server; works with Claude Code, Cursor,
  Claude Desktop, Codex, Gemini, Antigravity or any HTTP MCP client, and as a claude.ai or ChatGPT
  custom connector (sign in with the master password).
- **Real encryption.** Argon2id + XChaCha20-Poly1305 in a single file. Backups are encrypted
  before they leave.
- **Any private value.** API keys, tokens, usernames, IDs… up to 4000 characters each, with a
  description so the agent picks the right one.
- **Fixed URL on your domain**, or a temporary one with zero setup (Cloudflare Quick Tunnel).
- **CLI and desktop app**: turn the server on or off and copy the command from either. Light and
  dark mode.
- **Automatic backups** to Cloudflare R2 or AWS S3.

## Fixed URL

Without a domain, the URL changes every time you start the server. With a domain on Cloudflare
it stays fixed, and claude.ai or ChatGPT can connect to it as a custom connector:

```bash
brevikey setup            # once: sign in to Cloudflare and pick the domain
brevikey server command   # the command, whenever you need it
```

## Desktop app

```bash
cargo install --locked brevikey-gui
```

On Linux it first needs `sudo apt install libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev
libvulkan-dev libx11-xcb-dev libxcb1-dev libfontconfig-dev` (or equivalents).

Or download the Linux, macOS and Windows binaries from
[Releases](https://github.com/elvisbrevi/BreviKey/releases).

---

Everything else (backups, systemd, per-machine tokens, security, development) is in the
[full guide](https://github.com/elvisbrevi/BreviKey/blob/main/docs/GUIDE.md).
[MIT](https://github.com/elvisbrevi/BreviKey/blob/main/LICENSE) license.
