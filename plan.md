# BreviKey to-do plan

Status as of December 8, 2026. `main` already has the encrypted core, the CLI with the MCP
server (HTTP and stdio), the gpui GUI, the skill, R2 backups and the `brevikey setup` wizard
(PR #1), plus the wizard fixes for re-running Access and explaining permission errors (PR #2,
already merged). CI (fmt, clippy, tests and the GUI build) passes on `main`.

**Who does it:**
- 🙋 **Elvis**: needs your hands, your account or your machines.
- 🤖 **Claude**: I can do it myself from the cloud.
- 🤝 **Both**: you provide a detail or a permission and I do the rest.

## 1. Pending configuration

Already created in your Cloudflare account: the R2 bucket `brevikey-backups`, the tunnel
`brevikey-keys-elvisbrevi-cl` (pointing to `localhost:7878`) and the proxied CNAME for
`keys.elvisbrevi.cl`.

- [ ] 🙋 **Install BreviKey on your server** from `main`:
      `cargo install --locked brevikey` (or `cargo install --path crates/brevikey-cli`).
- [ ] 🙋 **Finish the wizard on your server**: `brevikey setup --hostname keys.elvisbrevi.cl`.
      It creates the missing Service Token and Cloudflare Access application/policy, and stores
      the Access secret in the real vault (not a test one). The wizard reuses the bucket,
      tunnel and DNS that already exist.
      - The Cloudflare token this cloud environment uses (id `005cf5b3…`) lacks
        *Access: Service Tokens Edit* and *Access: Apps and Policies Edit*, which is why it
        couldn't be finished from here. The token you paste into the wizard must have them (the
        template the wizard opens already includes them).
- [ ] 🙋 **Keep `brevikey serve` running as a service** (systemd on Linux) so it starts on its
      own and brings up the tunnel. You need to decide how the master password is provided
      (`BREVIKEY_PASSWORD` in a file with 0600 permissions, or a systemd credential).
- [x] 🤖 **Document and/or generate the systemd unit** (`brevikey service install` or an example in
      the README). The server handles SIGTERM today, but there's no unit or instructions.
- [ ] 🙋 (Optional) If you want future cloud threads to be able to touch Access, edit the
      permissions of token `005cf5b3…` in the Cloudflare dashboard or replace the environment's
      network secret (a secret change only applies in a new session).

## 2. Pending tests

- [ ] 🤝 **Test the R2 S3 credentials derived from the token** (token id + SHA-256 of the
      token). They couldn't be tested here because the proxy injects the token and the local
      variable is a placeholder. Test: `brevikey backup now` and `brevikey backup list` on your server.
- [ ] 🤝 **Test restore**: `brevikey backup restore` on a machine with no vault, using
      the R2 credentials, and check that it opens with the master password.
- [ ] 🙋 **Real end-to-end test**: `brevikey serve` + cloudflared on the server, then
      `brevikey connect laptop` and connect an agent from **another machine** (for example Claude
      Code with the URL `https://keys.elvisbrevi.cl/mcp` and the Access headers). Check:
      list, read, create, edit and delete; that a `read` token can't write; that a revoked
      token fails; and that Cloudflare rejects the request without the Access headers.
- [ ] 🙋 **GUI on real desktops**: Linux (X11 and Wayland), macOS and Windows. Check
      add, edit, delete, view, copy to clipboard, the "Remote access (Cloudflare)" panel, the
      start-server button and the cloud backup. So far it has only been built in CI and seen in
      screenshots in an environment without a real display.
- [x] 🤖 **Integration test for the HTTP MCP server** (tokens, scopes, `Origin` rejection,
      delay on an invalid token). Today there's only one test in `mcp.rs` and the Cloudflare
      API mock.
- [x] 🤖 **Backup tests against a fake S3** (for example MinIO or an HTTP mock) for
      `backup now/list/restore` without depending on R2.
- [ ] 🙋 **Test the skill** by copying `skill/brevikey` to `~/.claude/skills/` on a client
      machine and asking an agent to read and store a secret.

## 3. Pending development

- [x] **Cloudflare OAuth login** (PKCE) in `brevikey setup`, with the public "BreviKey" OAuth
      client: anyone with a Cloudflare account can authorize it. Logo `site/public/logo.png`, client
      URL `https://brevikey.elvisbrevi.cl`, verified with a TXT record on that host (keep it: the
      domain can't change after verification).
- [ ] 🤖 The desktop app still uses the pre-filled token link instead of the login.
- [x] 🤖 **AWS S3 as a backup destination**. Today `brevikey backup config s3` and the GUI show
      it as "coming soon" (`model.rs`). It's mostly reusing the R2 S3 client with a different
      URL and region.
- [x] 🤖 **Verify the checksum of the downloaded `cloudflared`**. `cloudflared::ensure()` fetches
      it from GitHub Releases without checking SHA-256 or a signature.
- [x] 🤖 **Automatic backups** (for example after every change or on an interval in
      `serve`). Backups are manual today.
- [x] 🤖 **Published binaries**: a release workflow that builds `brevikey` and `brevikey-gui`
      for Linux, macOS and Windows, so you don't depend on `cargo install`.
- [x] 🤖 **Change the master password from the GUI**. The core already has
      `Vault::change_password` and the CLI uses it, but the GUI doesn't expose it.

## 4. Code review

Search for `TODO`, `FIXME`, `todo!` and `unimplemented!` in the repo: **there are none**. The
AWS S3 "coming soon" markers were removed when it was implemented.

## Suggested order

1. Install on your server and run `brevikey setup --hostname keys.elvisbrevi.cl`.
2. Test backup and restore on R2.
3. End-to-end test from another machine.
4. systemd service to make it permanent.
5. GUI on real desktops.
6. Publish to crates.io: 0.1.0 was published by hand. Each later version is published by pushing
   its tag (`git tag vX.Y.Z && git push origin vX.Y.Z`): the release workflow builds the
   binaries and publishes the crates.
