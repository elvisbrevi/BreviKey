//! BreviKey desktop GUI, built with gpui (via GPUI Kit).

use std::path::PathBuf;
use std::time::Duration;

use brevikey_core::cloudflare::{self, CfApi, CloudSetup, SetupOptions, Zone};
use brevikey_core::{
    backup::BackupClient, paths, vault::MAX_VALUE_CHARS, BackupConfig, EntrySummary, EntryUpdate,
    NewEntry, Vault,
};
use gpui_kit::assets::IconName;
use gpui_kit::component::button::*;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::*;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

// Icons not included in GPUI Kit's default set.
gpui_kit::assets::icon_assets!(ExtraIcons, [Monitor]);

/// Default icons plus `ExtraIcons`, without embedding the full catalog (~7 MB).
struct AppAssets;

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> Result<Option<std::borrow::Cow<'static, [u8]>>> {
        if let Some(bytes) = ExtraIcons.load(path)? {
            return Ok(Some(bytes));
        }
        gpui_kit::assets::Assets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut paths = gpui_kit::assets::Assets.list(path)?;
        paths.extend(ExtraIcons.list(path)?);
        Ok(paths)
    }
}

/// Seconds after copying before the clipboard is cleared.
const CLIPBOARD_CLEAR_SECS: u64 = 30;

#[derive(PartialEq)]
enum Screen {
    Locked,
    Unlocked,
}

/// UI theme. Follows the system by default; the choice is saved in BreviKey's data folder
/// (if it can't be written, the system theme is used next time).
#[derive(Clone, Copy, PartialEq, Eq)]
enum ThemePref {
    System,
    Light,
    Dark,
}

impl ThemePref {
    fn file() -> PathBuf {
        paths::home_dir().join("gui-theme")
    }

    fn load() -> Self {
        // Fall back to the pre-English file name and values.
        let saved = std::fs::read_to_string(Self::file())
            .or_else(|_| std::fs::read_to_string(paths::home_dir().join("tema-gui")));
        match saved.as_deref().map(str::trim) {
            Ok("light" | "claro") => Self::Light,
            Ok("dark" | "oscuro") => Self::Dark,
            _ => Self::System,
        }
    }

    fn save(self) {
        let key = match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        };
        let _ = std::fs::create_dir_all(paths::home_dir());
        let _ = std::fs::write(Self::file(), key);
    }

    fn next(self) -> Self {
        match self {
            Self::System => Self::Light,
            Self::Light => Self::Dark,
            Self::Dark => Self::System,
        }
    }

    fn apply(self, window: &mut Window, cx: &mut App) {
        match self {
            Self::System => Theme::sync_system_appearance(Some(window), cx),
            Self::Light => Theme::change(ThemeMode::Light, Some(window), cx),
            Self::Dark => Theme::change(ThemeMode::Dark, Some(window), cx),
        }
    }

    fn icon(self) -> IconName {
        match self {
            Self::System => IconName::Monitor,
            Self::Light => IconName::Sun,
            Self::Dark => IconName::Moon,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::System => "Theme: system",
            Self::Light => "Theme: light",
            Self::Dark => "Theme: dark",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pane {
    Empty,
    View,
    Edit,
    New,
    Backup,
    Password,
    Cloud,
    Server,
}

struct BreviKeyApp {
    path: PathBuf,
    screen: Screen,
    vault: Option<Vault>,
    master: zeroize::Zeroizing<String>,

    // Unlock / create screen.
    password: Entity<InputState>,
    password_confirm: Entity<InputState>,

    // Main screen.
    entries: Vec<EntrySummary>,
    selected: Option<String>,
    pane: Pane,
    revealed: Option<String>,
    confirm_delete: bool,
    search: Entity<InputState>,
    f_name: Entity<InputState>,
    f_desc: Entity<InputState>,
    f_value: Entity<InputState>,
    theme_pref: ThemePref,

    // Master password change.
    pw_old: Entity<InputState>,
    pw_new: Entity<InputState>,
    pw_confirm: Entity<InputState>,

    // Backup. With `b_s3`, `b_account` holds the AWS region.
    b_s3: bool,
    b_account: Entity<InputState>,
    b_bucket: Entity<InputState>,
    b_key: Entity<InputState>,
    b_secret: Entity<InputState>,
    b_prefix: Entity<InputState>,
    busy: bool,
    reload_backup_form: bool,
    b_restore_pw: Entity<InputState>,

    // Cloudflare wizard.
    cf_token: Entity<InputState>,
    cf_sub: Entity<InputState>,
    cf_zones: Vec<Zone>,
    cf_zone: Option<usize>,
    cf_log: Vec<String>,
    cloud: Option<CloudSetup>,
    /// Fixed server connection (URL + token): always the same, to show and copy.
    connection: Option<brevikey_core::daemon::Connection>,
    /// Background MCP server (shared with `brevikey server`), if it is on.
    server: Option<brevikey_core::daemon::ServerInfo>,
    server_busy: bool,
    /// Bumped on every on/off: a poll started earlier doesn't overwrite the result.
    server_epoch: u64,
    confirm_restore: bool,

    status: Option<(SharedString, bool)>,
    _subs: Vec<Subscription>,
}

fn input(
    window: &mut Window,
    cx: &mut Context<BreviKeyApp>,
    placeholder: &str,
    masked: bool,
) -> Entity<InputState> {
    let ph = placeholder.to_string();
    cx.new(|cx| InputState::new(window, cx).placeholder(ph).masked(masked))
}

impl BreviKeyApp {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let path = paths::vault_path();
        let password = input(window, cx, "Master password", true);
        let password_confirm = input(window, cx, "Repeat the password", true);
        // The value can be any data (key, username, ID…), but it's masked like a password.
        let f_value = input(window, cx, "Private value", true);
        let theme_pref = ThemePref::load();
        theme_pref.apply(window, cx);
        let mut subs = vec![cx.observe_window_appearance(window, |this, window, cx| {
            if this.theme_pref == ThemePref::System {
                ThemePref::System.apply(window, cx);
            }
        })];
        // Reflect whether the server was turned on or off from the CLI.
        cx.spawn(async move |this, cx| loop {
            cx.background_executor().timer(Duration::from_secs(5)).await;
            let alive = this.update(cx, |this, cx| {
                if this.screen == Screen::Unlocked {
                    this.refresh_server(cx);
                }
            });
            if alive.is_err() {
                break;
            }
        })
        .detach();
        for pw in [&password, &password_confirm] {
            subs.push(
                cx.subscribe_in(pw, window, |this, _, ev: &InputEvent, window, cx| {
                    if let InputEvent::PressEnter { .. } = ev {
                        this.unlock(window, cx);
                    }
                }),
            );
        }
        let this = Self {
            path,
            screen: Screen::Locked,
            vault: None,
            master: zeroize::Zeroizing::new(String::new()),
            password,
            password_confirm,
            entries: Vec::new(),
            selected: None,
            pane: Pane::Empty,
            revealed: None,
            confirm_delete: false,
            search: input(window, cx, "Search…", false),
            f_name: input(window, cx, "UNIQUE_NAME", false),
            f_desc: input(
                window,
                cx,
                "Description: what it is and what it's for",
                false,
            ),
            f_value,
            theme_pref,
            pw_old: input(window, cx, "Current password", true),
            pw_new: input(window, cx, "New password", true),
            pw_confirm: input(window, cx, "Repeat the new password", true),
            b_s3: false,
            b_account: input(window, cx, "Cloudflare Account ID or AWS region", false),
            b_bucket: input(window, cx, "Bucket", false),
            b_key: input(window, cx, "Access Key ID", false),
            b_secret: input(window, cx, "Secret Access Key", true),
            b_prefix: input(window, cx, "brevikey/", false),
            reload_backup_form: false,
            b_restore_pw: input(
                window,
                cx,
                "Backup password (only if different from the current one)",
                true,
            ),
            cf_token: input(window, cx, "Paste the Cloudflare token here", true),
            cf_sub: cx.new(|cx| InputState::new(window, cx).default_value("keys")),
            cf_zones: Vec::new(),
            cf_zone: None,
            cf_log: Vec::new(),
            cloud: None,
            connection: None,
            server: None,
            server_busy: false,
            server_epoch: 0,
            busy: false,
            confirm_restore: false,
            status: None,
            _subs: subs,
        };
        this.password.update(cx, |s, cx| s.focus(window, cx));
        this
    }

    fn set_status(&mut self, msg: impl Into<SharedString>, error: bool) {
        self.status = Some((msg.into(), error));
    }

    fn report<T>(&mut self, r: brevikey_core::Result<T>) -> Option<T> {
        match r {
            Ok(v) => Some(v),
            Err(e) => {
                self.set_status(e.to_string(), true);
                None
            }
        }
    }

    // ----- Unlock -------------------------------------------------------

    fn unlock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let pw = zeroize::Zeroizing::new(self.password.read(cx).value().to_string());
        if pw.is_empty() {
            self.set_status("Enter the password", true);
            cx.notify();
            return;
        }
        let creating = !self.path.exists();
        let result = if creating {
            let confirm = self.password_confirm.read(cx).value().to_string();
            if *pw != confirm {
                self.set_status("Passwords don't match", true);
                cx.notify();
                return;
            }
            Vault::init(&self.path, &pw)
        } else {
            Vault::unlock(&self.path, &pw)
        };
        match result {
            Ok(v) => {
                self.vault = Some(v);
                self.master = pw;
                self.screen = Screen::Unlocked;
                self.status = None;
                self.refresh_server(cx);
                for s in [&self.password, &self.password_confirm] {
                    s.update(cx, |s, cx| s.set_value("", window, cx));
                }
                self.refresh();
                self.load_backup_form(window, cx);
                self.cloud = self
                    .vault
                    .as_mut()
                    .and_then(|v| v.cloud_setup().ok().flatten());
                self.load_connection();
                if creating {
                    // First run: go straight to the remote access wizard.
                    self.pane = Pane::Cloud;
                }
            }
            Err(e) => self.set_status(e.to_string(), true),
        }
        cx.notify();
    }

    fn lock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.connection = None;
        self.cf_token
            .update(cx, |s, cx| s.set_value("", window, cx));
        self.vault = None;
        self.master = zeroize::Zeroizing::new(String::new());
        self.entries.clear();
        self.selected = None;
        self.revealed = None;
        self.pane = Pane::Empty;
        self.screen = Screen::Locked;
        self.clear_form(window, cx);
        self.b_s3 = false;
        for s in [&self.b_secret, &self.pw_old, &self.pw_new, &self.pw_confirm] {
            s.update(cx, |s, cx| s.set_value("", window, cx));
        }
        self.password.update(cx, |s, cx| s.focus(window, cx));
        cx.notify();
    }

    fn refresh(&mut self) {
        if let Some(v) = self.vault.as_mut() {
            let r = v.list();
            if let Some(list) = self.report(r) {
                self.entries = list;
            }
        }
    }

    // ----- Secrets --------------------------------------------------------

    fn select(&mut self, id: String, cx: &mut Context<Self>) {
        self.selected = Some(id);
        self.pane = Pane::View;
        self.revealed = None;
        self.confirm_delete = false;
        self.status = None;
        cx.notify();
    }

    fn clear_form(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.f_name.update(cx, |s, cx| s.set_value("", window, cx));
        self.f_desc.update(cx, |s, cx| s.set_value("", window, cx));
        self.f_value.update(cx, |s, cx| s.set_value("", window, cx));
    }

    fn start_new(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.clear_form(window, cx);
        self.pane = Pane::New;
        self.status = None;
        self.f_name.update(cx, |s, cx| s.focus(window, cx));
        cx.notify();
    }

    fn start_edit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (Some(id), Some(v)) = (self.selected.clone(), self.vault.as_mut()) else {
            return;
        };
        let r = v.get(&id);
        let Some(e) = self.report(r) else { return };
        self.f_name
            .update(cx, |s, cx| s.set_value(e.name.clone(), window, cx));
        self.f_desc
            .update(cx, |s, cx| s.set_value(e.description.clone(), window, cx));
        // The value isn't loaded: it isn't exposed on screen and the single-line field can't
        // damage older values with line breaks. Empty = keep the current one.
        self.f_value.update(cx, |s, cx| s.set_value("", window, cx));
        self.pane = Pane::Edit;
        self.status = None;
        cx.notify();
    }

    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = self.f_name.read(cx).value().to_string();
        let description = self.f_desc.read(cx).value().to_string();
        let value = self.f_value.read(cx).value().to_string();
        let Some(v) = self.vault.as_mut() else { return };
        let r = if self.pane == Pane::New {
            v.add(NewEntry {
                name,
                description,
                value,
            })
        } else {
            let id = self.selected.clone().unwrap_or_default();
            v.update(
                &id,
                EntryUpdate {
                    name: Some(name),
                    description: Some(description),
                    value: (!value.is_empty()).then_some(value),
                },
            )
        };
        if let Some(e) = self.report(r) {
            let msg = if self.pane == Pane::New {
                "Saved"
            } else {
                "Updated"
            };
            self.set_status(format!("{msg}: {}", e.name), false);
            self.selected = Some(e.id.clone());
            self.pane = Pane::View;
            self.revealed = None;
            self.clear_form(window, cx);
            self.refresh();
        }
        cx.notify();
    }

    fn delete(&mut self, cx: &mut Context<Self>) {
        if !self.confirm_delete {
            self.confirm_delete = true;
            cx.notify();
            return;
        }
        let (Some(id), Some(v)) = (self.selected.clone(), self.vault.as_mut()) else {
            return;
        };
        let r = v.remove(&id);
        if let Some(e) = self.report(r) {
            self.set_status(format!("Deleted: {}", e.name), false);
            self.selected = None;
            self.pane = Pane::Empty;
            self.refresh();
        }
        self.confirm_delete = false;
        cx.notify();
    }

    fn toggle_reveal(&mut self, cx: &mut Context<Self>) {
        if self.revealed.is_some() {
            self.revealed = None;
        } else if let (Some(id), Some(v)) = (self.selected.clone(), self.vault.as_mut()) {
            let r = v.get(&id);
            if let Some(e) = self.report(r) {
                self.revealed = Some(e.value.clone());
            }
        }
        cx.notify();
    }

    fn copy(&mut self, cx: &mut Context<Self>) {
        let (Some(id), Some(v)) = (self.selected.clone(), self.vault.as_mut()) else {
            return;
        };
        let r = v.get(&id);
        let Some(e) = self.report(r) else { return };
        let value = e.value.clone();
        cx.write_to_clipboard(ClipboardItem::new_string(value.clone()));
        self.set_status(
            format!(
                "Copied \"{}\". Clipboard will be cleared in {CLIPBOARD_CLEAR_SECS} s",
                e.name
            ),
            false,
        );
        cx.spawn(async move |_, cx| {
            cx.background_executor()
                .timer(Duration::from_secs(CLIPBOARD_CLEAR_SECS))
                .await;
            cx.update(|cx| {
                let current = cx.read_from_clipboard().and_then(|c| c.text());
                if current.as_deref() == Some(value.as_str()) {
                    cx.write_to_clipboard(ClipboardItem::new_string(String::new()));
                }
            });
        })
        .detach();
        cx.notify();
    }

    // ----- Backup --------------------------------------------------------

    fn load_backup_form(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(v) = self.vault.as_mut() else { return };
        let r = v.backup_config();
        let (s3, account_id, bucket, access_key_id, secret_access_key, prefix) =
            match self.report(r) {
                Some(Some(BackupConfig::CloudflareR2 {
                    account_id,
                    bucket,
                    access_key_id,
                    secret_access_key,
                    prefix,
                })) => (
                    false,
                    account_id,
                    bucket,
                    access_key_id,
                    secret_access_key,
                    prefix,
                ),
                Some(Some(BackupConfig::AwsS3 {
                    region,
                    bucket,
                    access_key_id,
                    secret_access_key,
                    prefix,
                })) => (
                    true,
                    region,
                    bucket,
                    access_key_id,
                    secret_access_key,
                    prefix,
                ),
                _ => return,
            };
        {
            self.b_s3 = s3;
            self.b_account
                .update(cx, |s, cx| s.set_value(account_id, window, cx));
            self.b_bucket
                .update(cx, |s, cx| s.set_value(bucket, window, cx));
            self.b_key
                .update(cx, |s, cx| s.set_value(access_key_id, window, cx));
            self.b_secret
                .update(cx, |s, cx| s.set_value(secret_access_key, window, cx));
            self.b_prefix
                .update(cx, |s, cx| s.set_value(prefix, window, cx));
        }
    }

    fn backup_form(&self, cx: &App) -> BackupConfig {
        let val = |e: &Entity<InputState>| e.read(cx).value().trim().to_string();
        let prefix = val(&self.b_prefix);
        let prefix = if prefix.is_empty() {
            brevikey_core::default_prefix()
        } else {
            prefix
        };
        if self.b_s3 {
            BackupConfig::AwsS3 {
                region: val(&self.b_account),
                bucket: val(&self.b_bucket),
                access_key_id: val(&self.b_key),
                secret_access_key: val(&self.b_secret),
                prefix,
            }
        } else {
            BackupConfig::CloudflareR2 {
                account_id: val(&self.b_account),
                bucket: val(&self.b_bucket),
                access_key_id: val(&self.b_key),
                secret_access_key: val(&self.b_secret),
                prefix,
            }
        }
    }

    /// Switching provider clears the fields: one provider's credentials don't work on the other.
    fn set_provider(&mut self, s3: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.b_s3 != s3 {
            self.b_s3 = s3;
            for s in [&self.b_account, &self.b_bucket, &self.b_key, &self.b_secret] {
                s.update(cx, |s, cx| s.set_value("", window, cx));
            }
        }
        cx.notify();
    }

    fn change_password(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let val = |e: &Entity<InputState>| zeroize::Zeroizing::new(e.read(cx).value().to_string());
        let (old, new, confirm) = (val(&self.pw_old), val(&self.pw_new), val(&self.pw_confirm));
        // The core validates the current password and minimum length.
        if *new != *confirm {
            self.set_status("New passwords don't match", true);
            cx.notify();
            return;
        }
        let Some(v) = self.vault.as_mut() else { return };
        let r = v.change_password(&old, &new);
        if self.report(r).is_some() {
            self.master = new;
            for s in [&self.pw_old, &self.pw_new, &self.pw_confirm] {
                s.update(cx, |s, cx| s.set_value("", window, cx));
            }
            self.set_status(
                "Password changed. Earlier backups still use the old password.",
                false,
            );
        }
        cx.notify();
    }

    fn save_backup_config(&mut self, cx: &mut Context<Self>) -> bool {
        let cfg = self.backup_form(cx);
        let (BackupConfig::CloudflareR2 {
            account_id: a,
            bucket,
            access_key_id,
            secret_access_key,
            ..
        }
        | BackupConfig::AwsS3 {
            region: a,
            bucket,
            access_key_id,
            secret_access_key,
            ..
        }) = &cfg;
        if [a, bucket, access_key_id, secret_access_key]
            .iter()
            .any(|s| s.is_empty())
        {
            self.set_status("Fill in all backup fields", true);
            cx.notify();
            return false;
        }
        let Some(v) = self.vault.as_mut() else {
            return false;
        };
        let r = v.set_backup_config(Some(cfg));
        let ok = self.report(r).is_some();
        if ok {
            self.set_status("Backup settings saved (encrypted in the vault)", false);
        }
        cx.notify();
        ok
    }

    fn backup_now(&mut self, cx: &mut Context<Self>) {
        if self.busy || !self.save_backup_config(cx) {
            return;
        }
        let Some(v) = self.vault.as_ref() else { return };
        let bytes = match v.encrypted_bytes() {
            Ok(b) => b,
            Err(e) => return self.set_status(e.to_string(), true),
        };
        let cfg = self.backup_form(cx);
        self.busy = true;
        self.set_status("Uploading backup…", false);
        cx.notify();
        let task = cx
            .background_executor()
            .spawn(async move { BackupClient::new(&cfg)?.upload(&bytes) });
        cx.spawn(async move |this, cx| {
            let r = task.await;
            let _ = this.update(cx, |this, cx| {
                this.busy = false;
                match r {
                    Ok(key) => this.set_status(format!("Backup uploaded: {key}"), false),
                    Err(e) => this.set_status(e.to_string(), true),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn restore_latest(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if !self.confirm_restore {
            self.confirm_restore = true;
            self.set_status(
                "The current vault will be replaced with the latest backup. Click again to confirm.",
                true,
            );
            cx.notify();
            return;
        }
        self.confirm_restore = false;
        let cfg = self.backup_form(cx);
        let restore_pw = self.b_restore_pw.read(cx).value().to_string();
        self.busy = true;
        self.set_status("Downloading backup…", false);
        cx.notify();
        let task = cx
            .background_executor()
            .spawn(async move { BackupClient::new(&cfg)?.download(None) });
        cx.spawn(async move |this, cx| {
            let r = task.await;
            let _ = this.update(cx, |this, cx| {
                this.busy = false;
                // The backup may predate a password change.
                let pw = if restore_pw.is_empty() {
                    this.master.clone()
                } else {
                    zeroize::Zeroizing::new(restore_pw)
                };
                let res = r.and_then(|bytes| match this.vault.as_mut() {
                    Some(v) => v.replace_with(&bytes, &pw),
                    None => Ok(()),
                });
                match res {
                    Ok(()) => {
                        // From now on the master password is the backup's.
                        this.master = pw;
                        this.reload_backup_form = true;
                        this.refresh();
                        this.selected = None;
                        this.set_status(
                            "Backup restored (the previous vault was kept as .prev)",
                            false,
                        );
                    }
                    Err(e) => this.set_status(format!("Restore failed: {e}"), true),
                }
                cx.notify();
            });
        })
        .detach();
    }

    // ----- Cloudflare wizard ------------------------------------------

    fn cf_find_zones(&mut self, cx: &mut Context<Self>) {
        let token = self.cf_token.read(cx).value().trim().to_string();
        if token.is_empty() {
            return self.set_status("Paste the Cloudflare token first", true);
        }
        self.busy = true;
        self.set_status("Checking your Cloudflare account…", false);
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let api = CfApi::new(&token);
            api.verify()?;
            api.zones()
        });
        cx.spawn(async move |this, cx| {
            let r = task.await;
            let _ = this.update(cx, |this, cx| {
                this.busy = false;
                match r {
                    Ok(z) if z.is_empty() => this.set_status(
                        "Your account has no active domains. Add one in Cloudflare and try again.",
                        true,
                    ),
                    Ok(z) => {
                        this.cf_zone = (z.len() == 1).then_some(0);
                        this.cf_zones = z;
                        this.set_status("Token is valid. Choose the domain.", false);
                    }
                    Err(e) => this.set_status(format!("Invalid token: {e}"), true),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn cf_hostname(&self, cx: &App) -> Option<String> {
        let zone = self.cf_zones.get(self.cf_zone?)?;
        let sub = self.cf_sub.read(cx).value().trim().to_string();
        Some(if sub.is_empty() {
            zone.name.clone()
        } else {
            format!("{sub}.{}", zone.name)
        })
    }

    fn cf_run(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let (Some(i), Some(hostname)) = (self.cf_zone, self.cf_hostname(cx)) else {
            return self.set_status("Choose a domain", true);
        };
        let zone = self.cf_zones[i].clone();
        let token = self.cf_token.read(cx).value().trim().to_string();
        let opts = SetupOptions {
            account_id: zone.account_id.clone(),
            zone,
            hostname,
            bucket: cloudflare::DEFAULT_BUCKET.into(),
            local_port: cloudflare::DEFAULT_PORT,
            access: false,
        };
        self.busy = true;
        self.cf_log.clear();
        self.set_status("Setting up Cloudflare… this may take a minute", false);
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let mut log = Vec::new();
            let r = CfApi::new(&token).run_setup(&opts, |m| log.push(m.to_string()));
            if r.is_ok() {
                match brevikey_core::cloudflared::ensure() {
                    Ok(p) => log.push(format!("cloudflared ready at {}", p.display())),
                    Err(e) => log.push(format!("Warning: {e}")),
                }
            }
            (r, log)
        });
        cx.spawn(async move |this, cx| {
            let (r, log) = task.await;
            let _ = this.update(cx, |this, cx| {
                this.busy = false;
                this.cf_log = log;
                match r {
                    Ok(res) => {
                        let saved = this.vault.as_mut().map(|v| {
                            v.set_cloud_setup(Some(res.cloud.clone()))?;
                            // Don't overwrite an AWS S3 backup the user already chose.
                            let keep_s3 =
                                matches!(v.backup_config()?, Some(BackupConfig::AwsS3 { .. }));
                            if let Some(b) = res.backup.clone().filter(|_| !keep_s3) {
                                v.set_backup_config(Some(b))?;
                            }
                            Ok::<_, brevikey_core::Error>(())
                        });
                        if let Some(Err(e)) = saved {
                            this.set_status(e.to_string(), true);
                        } else {
                            this.reload_backup_form = true;
                            this.set_status(format!("Done: {}", res.cloud.public_url()), false);
                            this.cloud = Some(res.cloud);
                            this.load_connection();
                        }
                    }
                    Err(e) => this.set_status(e.to_string(), true),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Fixed command to add the MCP on other machines (computed once per session).
    /// Recomputes the command with the current token and running server. Called on
    /// unlock, when the server state changes and in the 5 s poll (so a token revoked
    /// from the CLI updates on its own); never from render.
    fn load_connection(&mut self) {
        let Some(v) = self.vault.as_mut() else { return };
        let token = v.server_token();
        let Some(token) = self.report(token) else {
            return;
        };
        let conn =
            brevikey_core::daemon::connection(&token, self.cloud.as_ref(), self.server.as_ref());
        if self.connection.as_ref().map(|c| c.claude_command()) != Some(conn.claude_command()) {
            self.connection = Some(conn);
        }
    }

    fn cli_path() -> Option<PathBuf> {
        let name = if cfg!(windows) {
            "brevikey.exe"
        } else {
            "brevikey"
        };
        let sibling = std::env::current_exe().ok()?.parent()?.join(name);
        if sibling.exists() {
            return Some(sibling);
        }
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path)
            .map(|d| d.join(name))
            .find(|p| p.exists())
    }

    /// Queries the real state (it may have been turned on or off from the CLI).
    fn refresh_server(&mut self, cx: &mut Context<Self>) {
        let epoch = self.server_epoch;
        let task = cx
            .background_executor()
            .spawn(async { brevikey_core::daemon::running() });
        cx.spawn(async move |this, cx| {
            let info = task.await;
            let _ = this.update(cx, |this, cx| {
                if this.server_busy || this.server_epoch != epoch {
                    return;
                }
                if this.server != info {
                    this.apply_server(info);
                } else {
                    this.load_connection();
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn apply_server(&mut self, info: Option<brevikey_core::daemon::ServerInfo>) {
        self.set_status(
            match &info {
                Some(i) => format!("MCP server on at {}", i.url()),
                None => "MCP server off".into(),
            },
            false,
        );
        self.server = info;
        self.load_connection();
    }

    /// Turns the background MCP server on or off. It stays on even if the app is closed
    /// or locked, just like `brevikey server on`.
    fn toggle_server(&mut self, cx: &mut Context<Self>) {
        if self.server_busy {
            return;
        }
        let turn_on = self.server.is_none();
        let cli = Self::cli_path();
        if turn_on && cli.is_none() {
            return self.set_status(
                "Can't find the `brevikey` command. Install it to turn the server on.",
                true,
            );
        }
        let path = self.path.clone();
        let master = self.master.clone();
        self.server_busy = true;
        self.server_epoch += 1;
        self.set_status(
            if turn_on {
                "Starting server…"
            } else {
                "Stopping server…"
            },
            false,
        );
        let task = cx.background_executor().spawn(async move {
            if !turn_on {
                return brevikey_core::daemon::stop()
                    .map(|_| None)
                    .map_err(|e| e.to_string());
            }
            // Errors go to a file, not a pipe: on Windows the server would inherit the
            // pipe and this wait wouldn't end until it was stopped.
            let err_path = paths::home_dir().join("server-on.err");
            let err_file = std::fs::File::create(&err_path).map_err(|e| e.to_string())?;
            let status = std::process::Command::new(cli.expect("checked above"))
                .arg("--vault")
                .arg(&path)
                .args(["server", "on"])
                .env("BREVIKEY_PASSWORD", master.as_str())
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(err_file)
                .status()
                .map_err(|e| e.to_string())?;
            let err = std::fs::read_to_string(&err_path).unwrap_or_default();
            let _ = std::fs::remove_file(&err_path);
            if !status.success() {
                return Err(err.trim().trim_start_matches("error: ").to_string());
            }
            Ok(brevikey_core::daemon::running())
        });
        cx.spawn(async move |this, cx| {
            let r = task.await;
            let _ = this.update(cx, |this, cx| {
                this.server_busy = false;
                match r {
                    Ok(info) => this.apply_server(info),
                    Err(e) => this.set_status(format!("MCP server: {e}"), true),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// Fixed URL and command to add the MCP on another machine, with a copy button.
    fn connection_panel(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let Some(conn) = self.connection.clone() else {
            return div().into_any_element();
        };
        let theme = cx.theme().clone();
        let mono = |t: String| {
            div()
                .p_3()
                .rounded_md()
                .bg(theme.muted)
                .font_family("monospace")
                .text_xs()
                .child(t)
        };
        let cmd = conn.claude_command();
        div()
            .v_flex()
            .gap_2()
            .child(Self::field(
                if brevikey_core::cloudflared::is_quick_url(&conn.url) {
                    "Server URL (temporary)"
                } else {
                    "Server URL"
                },
                cx,
            ))
            .child(mono(conn.url.clone()))
            .child(Self::field(
                if conn.public {
                    "On each remote machine, add the MCP to Claude Code with"
                } else {
                    "On this machine, add the MCP to Claude Code with"
                },
                cx,
            ))
            .child(mono(cmd.clone()))
            .child(
                div().flex().gap_2().child(
                    Button::new("copy-conn")
                        .primary()
                        .label("Copy command")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(cmd.clone()));
                            this.set_status("Command copied", false);
                            cx.notify();
                        })),
                ),
            )
            .when_some(conn.warning(), |d, w| {
                d.child(
                    div()
                        .text_sm()
                        .text_color(theme.muted_foreground)
                        .child(format!("Warning: {w}")),
                )
            })
            .into_any_element()
    }

    fn server_label(&self) -> &'static str {
        match (self.server_busy, &self.server) {
            (true, _) => "MCP server: …",
            (false, Some(_)) => "● MCP server on",
            (false, None) => "○ MCP server off",
        }
    }

    fn server_button(&self, id: &'static str, cx: &mut Context<Self>) -> Button {
        let label = self.server_label();
        Button::new(id)
            .when(self.server.is_some(), |b| b.primary())
            .when(self.server.is_none(), |b| b.outline())
            .disabled(self.server_busy)
            .label(label)
            .tooltip(if self.server.is_some() {
                "Click to turn it off"
            } else {
                "Click to turn it on: connected agents will be able to read your secrets"
            })
            .on_click(cx.listener(|this, _, _, cx| this.toggle_server(cx)))
    }

    fn render_cloud(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let muted = theme.muted_foreground;
        let mono = |t: String| {
            div()
                .p_3()
                .rounded_md()
                .bg(theme.muted)
                .font_family("monospace")
                .text_xs()
                .child(t)
        };
        let mut col = div()
            .v_flex()
            .gap_3()
            .child(
                div()
                    .text_xl()
                    .font_weight(FontWeight::BOLD)
                    .child("Remote access for agents"),
            )
            .child(div().text_sm().text_color(muted).child(
                "Sets up everything in your Cloudflare account: tunnel, domain and R2 backups. \
                 Other machines don't need to install anything.",
            ));

        if let Some(cloud) = self.cloud.clone() {
            col = col
                .child(div().child(format!("✅ Set up at {}", cloud.public_url())))
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .child(
                            Button::new("to-server")
                                .primary()
                                .label("View URL and command")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.pane = Pane::Server;
                                    cx.notify();
                                })),
                        )
                        .child(Button::new("redo").ghost().label("Set up again").on_click(
                            cx.listener(|this, _, _, cx| {
                                this.cloud = None;
                                cx.notify();
                            }),
                        )),
                );
            if !self.cf_log.is_empty() {
                col = col.child(mono(self.cf_log.join("\n")));
            }
            return col.into_any_element();
        }

        col = col
            .child(Self::field("Step 1 · Sign in to Cloudflare and create the token (it comes with just the right permissions)", cx))
            .child(div().flex().child(
                Button::new("open-cf")
                    .outline()
                    .label("Open Cloudflare")
                    .on_click(cx.listener(|_, _, _, cx| cx.open_url(&cloudflare::token_template_url()))),
            ))
            .child(Self::field("Step 2 · Paste the token", cx))
            .child(Input::new(&self.cf_token).mask_toggle())
            .child(div().flex().child(
                Button::new("zones")
                    .outline()
                    .loading(self.busy && self.cf_zones.is_empty())
                    .label("Find my domains")
                    .on_click(cx.listener(|this, _, _, cx| this.cf_find_zones(cx))),
            ));
        if !self.cf_zones.is_empty() {
            let buttons: Vec<_> = self
                .cf_zones
                .iter()
                .enumerate()
                .map(|(i, z)| {
                    let b =
                        Button::new(SharedString::from(format!("zone-{i}"))).label(z.name.clone());
                    let b = if self.cf_zone == Some(i) {
                        b.primary()
                    } else {
                        b.outline()
                    };
                    b.on_click(cx.listener(move |this, _, _, cx| {
                        this.cf_zone = Some(i);
                        cx.notify();
                    }))
                })
                .collect();
            let host = self.cf_hostname(cx).unwrap_or_default();
            col = col
                .child(Self::field("Step 3 · Choose the domain and subdomain", cx))
                .child(div().flex().flex_wrap().gap_2().children(buttons))
                .child(Input::new(&self.cf_sub))
                .when(!host.is_empty(), |d| {
                    d.child(div().text_sm().child(format!("Address: https://{host}")))
                })
                .child(
                    div().flex().child(
                        Button::new("run-cf")
                            .primary()
                            .loading(self.busy)
                            .label("Set up everything")
                            .on_click(cx.listener(|this, _, _, cx| this.cf_run(cx))),
                    ),
                );
        }
        if !self.cf_log.is_empty() {
            col = col.child(mono(self.cf_log.join("\n")));
        }
        col.into_any_element()
    }

    // ----- Render ---------------------------------------------------------

    fn render_status(&self, cx: &App) -> impl IntoElement {
        let theme = cx.theme();
        div()
            .min_h(px(20.))
            .text_sm()
            .children(self.status.as_ref().map(|(m, err)| {
                div()
                    .text_color(if *err {
                        gpui_kit::red()
                    } else {
                        theme.muted_foreground
                    })
                    .child(m.clone())
            }))
    }

    fn render_locked(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let creating = !self.path.exists();
        let theme_button = self.theme_button(cx);
        let theme = cx.theme();
        div()
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .bg(theme.secondary)
            .child(div().absolute().top_3().right_3().child(theme_button))
            .child(
            div()
                .w(px(380.))
                .v_flex()
                .gap_3()
                .p_6()
                .bg(theme.background)
                .border_1()
                .border_color(theme.border)
                .rounded_xl()
                .shadow_lg()
                .child(div().text_2xl().font_weight(FontWeight::BOLD).child("BreviKey"))
                .child(
                    div()
                        .text_sm()
                        .text_color(theme.muted_foreground)
                        .child(if creating {
                            "Create your vault: choose a master password. It can't be recovered if you forget it."
                        } else {
                            "Enter your master password to unlock."
                        }),
                )
                .child(Input::new(&self.password).mask_toggle())
                .children(creating.then(|| Input::new(&self.password_confirm)))
                .child(
                    Button::new("unlock")
                        .primary()
                        .label(if creating { "Create vault" } else { "Unlock" })
                        .on_click(cx.listener(|this, _, window, cx| this.unlock(window, cx))),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(self.path.display().to_string()),
                )
                .child(self.render_status(cx)),
        )
    }

    fn render_sidebar(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let q = self.search.read(cx).value().to_lowercase();
        let theme = cx.theme().clone();
        let items: Vec<_> = self
            .entries
            .iter()
            .filter(|e| {
                q.is_empty()
                    || e.name.to_lowercase().contains(&q)
                    || e.description.to_lowercase().contains(&q)
            })
            .map(|e| {
                let id = e.id.clone();
                let active = self.selected.as_deref() == Some(&e.id)
                    && matches!(self.pane, Pane::View | Pane::Edit);
                div()
                    .id(SharedString::from(format!("entry-{}", e.id)))
                    .v_flex()
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .cursor_pointer()
                    .when(active, |d| {
                        d.bg(theme.sidebar_accent)
                            .text_color(theme.sidebar_accent_foreground)
                    })
                    .hover(|d| d.bg(theme.sidebar_accent))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(e.name.clone()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .truncate()
                            .child(if e.description.is_empty() {
                                "(no description)".to_string()
                            } else {
                                e.description.clone()
                            }),
                    )
                    .on_click(cx.listener(move |this, _, _, cx| this.select(id.clone(), cx)))
            })
            .collect();
        let count = items.len();
        div()
            .w(px(300.))
            .flex_shrink_0()
            .h_full()
            .v_flex()
            .gap_2()
            .p_3()
            .bg(theme.sidebar)
            .text_color(theme.sidebar_foreground)
            .border_r_1()
            .border_color(theme.sidebar_border)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::BOLD)
                            .child("BreviKey"),
                    )
                    .child(
                        div().flex().gap_1().child(self.theme_button(cx)).child(
                            Button::new("lock")
                                .ghost()
                                .small()
                                .label("Lock")
                                .on_click(cx.listener(|this, _, window, cx| this.lock(window, cx))),
                        ),
                    ),
            )
            .child(Input::new(&self.search).cleanable(true))
            .child(
                div()
                    .id("entries")
                    .flex_1()
                    .overflow_y_scroll()
                    .v_flex()
                    .gap_1()
                    .children(items)
                    .when(count == 0, |d| {
                        d.child(
                            div()
                                .p_3()
                                .text_sm()
                                .text_color(theme.muted_foreground)
                                .child("No results"),
                        )
                    }),
            )
            .child(
                Button::new("srv-side")
                    .when(self.server.is_some(), |b| b.primary())
                    .when(self.server.is_none(), |b| b.outline())
                    .label(self.server_label())
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.pane = Pane::Server;
                        this.status = None;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("new")
                    .primary()
                    .label("+ New")
                    .on_click(cx.listener(|this, _, window, cx| this.start_new(window, cx))),
            )
            .child(
                Button::new("cloud")
                    .outline()
                    .label("Remote access (Cloudflare)")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.pane = Pane::Cloud;
                        this.status = None;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("backup")
                    .outline()
                    .label("Cloud backup")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.pane = Pane::Backup;
                        this.status = None;
                        this.confirm_restore = false;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("password")
                    .ghost()
                    .label("Change master password")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.pane = Pane::Password;
                        this.status = None;
                        cx.notify();
                    })),
            )
    }

    fn theme_button(&self, cx: &mut Context<Self>) -> Button {
        Button::new("theme")
            .ghost()
            .small()
            .icon(self.theme_pref.icon())
            .tooltip(self.theme_pref.label())
            .on_click(cx.listener(|this, _, window, cx| {
                this.theme_pref = this.theme_pref.next();
                this.theme_pref.save();
                this.theme_pref.apply(window, cx);
                cx.notify();
            }))
    }

    fn field(label: &'static str, cx: &App) -> Div {
        div()
            .text_xs()
            .text_color(cx.theme().muted_foreground)
            .child(label)
    }

    fn render_view(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let Some(id) = self.selected.clone() else {
            return div().into_any_element();
        };
        let Some(e) = self.entries.iter().find(|e| e.id == id).cloned() else {
            return div().into_any_element();
        };
        let theme = cx.theme().clone();
        let value_text = match &self.revealed {
            Some(v) => v.clone(),
            None => "••••••••••••".to_string(),
        };
        div()
            .v_flex()
            .gap_4()
            .child(
                div()
                    .text_2xl()
                    .font_weight(FontWeight::BOLD)
                    .child(e.name.clone()),
            )
            .child(
                div()
                    .v_flex()
                    .gap_1()
                    .child(Self::field("Description", cx))
                    .child(div().child(if e.description.is_empty() {
                        "—".to_string()
                    } else {
                        e.description.clone()
                    })),
            )
            .child(
                div()
                    .v_flex()
                    .gap_1()
                    .child(Self::field("Value", cx))
                    .child(
                        div()
                            .p_3()
                            .rounded_md()
                            .bg(theme.muted)
                            .font_family("monospace")
                            .text_sm()
                            .whitespace_normal()
                            .child(value_text),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("reveal")
                            .outline()
                            .label(if self.revealed.is_some() {
                                "Hide"
                            } else {
                                "Show"
                            })
                            .on_click(cx.listener(|this, _, _, cx| this.toggle_reveal(cx))),
                    )
                    .child(
                        Button::new("copy")
                            .primary()
                            .label("Copy")
                            .on_click(cx.listener(|this, _, _, cx| this.copy(cx))),
                    )
                    .child(
                        Button::new("edit").outline().label("Edit").on_click(
                            cx.listener(|this, _, window, cx| this.start_edit(window, cx)),
                        ),
                    )
                    .child(
                        Button::new("delete")
                            .danger()
                            .label(if self.confirm_delete {
                                "Sure? Delete"
                            } else {
                                "Delete"
                            })
                            .on_click(cx.listener(|this, _, _, cx| this.delete(cx))),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(format!(
                        "ID {} · created {} · updated {}",
                        e.id,
                        e.created_at.format("%Y-%m-%d %H:%M"),
                        e.updated_at.format("%Y-%m-%d %H:%M")
                    )),
            )
            .into_any_element()
    }

    fn render_form(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let title = if self.pane == Pane::New {
            "New secret"
        } else {
            "Edit secret"
        };
        div()
            .v_flex()
            .gap_3()
            .child(div().text_xl().font_weight(FontWeight::BOLD).child(title))
            .child(Self::field("Name (unique)", cx))
            .child(Input::new(&self.f_name))
            .child(Self::field("Description", cx))
            .child(Input::new(&self.f_desc))
            .child(
                div()
                    .flex()
                    .justify_between()
                    .child(Self::field(
                        if self.pane == Pane::New {
                            "Value (stored encrypted and hidden)"
                        } else {
                            "New value (leave empty to keep the current one)"
                        },
                        cx,
                    ))
                    .child({
                        let n = self.f_value.read(cx).value().chars().count();
                        let theme = cx.theme();
                        div()
                            .text_xs()
                            .text_color(if n > MAX_VALUE_CHARS {
                                theme.danger
                            } else {
                                theme.muted_foreground
                            })
                            .child(format!("{n}/{MAX_VALUE_CHARS}"))
                    }),
            )
            .child(Input::new(&self.f_value).mask_toggle())
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("save")
                            .primary()
                            .label("Save")
                            .disabled(
                                self.f_value.read(cx).value().chars().count() > MAX_VALUE_CHARS,
                            )
                            .on_click(cx.listener(|this, _, window, cx| this.save(window, cx))),
                    )
                    .child(
                        Button::new("cancel")
                            .ghost()
                            .label("Cancel")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.pane = if this.selected.is_some() {
                                    Pane::View
                                } else {
                                    Pane::Empty
                                };
                                this.clear_form(window, cx);
                                cx.notify();
                            })),
                    ),
            )
            .into_any_element()
    }

    fn render_backup(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        div()
            .v_flex()
            .gap_3()
            .child(div().text_xl().font_weight(FontWeight::BOLD).child("Cloud backup"))
            .child(
                div()
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child("The vault file is uploaded already encrypted: the provider never sees your data in plain text."),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("p-r2")
                            .when(!self.b_s3, |b| b.primary())
                            .when(self.b_s3, |b| b.outline())
                            .label("Cloudflare R2")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.set_provider(false, window, cx)
                            })),
                    )
                    .child(
                        Button::new("p-s3")
                            .when(self.b_s3, |b| b.primary())
                            .when(!self.b_s3, |b| b.outline())
                            .label("AWS S3")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.set_provider(true, window, cx)
                            })),
                    ),
            )
            .child(Self::field(if self.b_s3 { "Region (e.g. us-east-1)" } else { "Account ID" }, cx))
            .child(Input::new(&self.b_account))
            .child(Self::field("Bucket", cx))
            .child(Input::new(&self.b_bucket))
            .child(Self::field("Access Key ID", cx))
            .child(Input::new(&self.b_key))
            .child(Self::field("Secret Access Key", cx))
            .child(Input::new(&self.b_secret).mask_toggle())
            .child(Self::field("Prefix inside the bucket", cx))
            .child(Input::new(&self.b_prefix))
            .child(Self::field("To restore a backup made with a different password", cx))
            .child(Input::new(&self.b_restore_pw).mask_toggle())
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("b-save")
                            .outline()
                            .label("Save settings")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.save_backup_config(cx);
                            })),
                    )
                    .child(
                        Button::new("b-now")
                            .primary()
                            .loading(self.busy)
                            .label("Back up now")
                            .on_click(cx.listener(|this, _, _, cx| this.backup_now(cx))),
                    )
                    .child(
                        Button::new("b-restore")
                            .danger()
                            .label(if self.confirm_restore { "Confirm restore" } else { "Restore latest" })
                            .on_click(cx.listener(|this, _, _, cx| this.restore_latest(cx))),
                    ),
            )
            .into_any_element()
    }

    fn render_server(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        div()
            .v_flex()
            .gap_3()
            .child(
                div()
                    .text_xl()
                    .font_weight(FontWeight::BOLD)
                    .child("MCP server"),
            )
            .child(div().text_sm().text_color(theme.muted_foreground).child(
                "While it's on, agents on other machines use your secrets just by \
                 adding this MCP: they install nothing. It stays on even if you close the app.",
            ))
            .child(div().flex().child(self.server_button("srv", cx)))
            .child(self.connection_panel(cx))
            .into_any_element()
    }

    fn render_password(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        div()
            .v_flex()
            .gap_3()
            .child(
                div()
                    .text_xl()
                    .font_weight(FontWeight::BOLD)
                    .child("Master password"),
            )
            .child(
                div().text_sm().text_color(theme.muted_foreground).child(
                    "Re-encrypts the vault key. Your secrets and agent tokens don't change.",
                ),
            )
            .child(Self::field("Current password", cx))
            .child(Input::new(&self.pw_old).mask_toggle())
            .child(Self::field("New password", cx))
            .child(Input::new(&self.pw_new).mask_toggle())
            .child(Self::field("Repeat the new password", cx))
            .child(Input::new(&self.pw_confirm).mask_toggle())
            .child(
                div().flex().child(
                    Button::new("pw-save")
                        .primary()
                        .label("Change password")
                        .on_click(
                            cx.listener(|this, _, window, cx| this.change_password(window, cx)),
                        ),
                ),
            )
            .into_any_element()
    }

    fn render_unlocked(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let content = match self.pane {
            Pane::Empty => div()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .text_color(theme.muted_foreground)
                .child(if self.entries.is_empty() {
                    "Your vault is empty. Click \"+ New\" to save your first secret."
                } else {
                    "Select an item from the list."
                })
                .into_any_element(),
            Pane::View => self.render_view(cx),
            Pane::Edit | Pane::New => self.render_form(cx),
            Pane::Backup => self.render_backup(cx),
            Pane::Password => self.render_password(cx),
            Pane::Server => self.render_server(cx),
            Pane::Cloud => self.render_cloud(cx),
        };
        div()
            .size_full()
            .flex()
            .bg(theme.background)
            .text_color(theme.foreground)
            .child(self.render_sidebar(cx))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .v_flex()
                    .child(
                        div()
                            .id("content")
                            .flex_1()
                            .overflow_y_scroll()
                            .p_6()
                            .child(content),
                    )
                    .child(
                        div()
                            .px_6()
                            .py_2()
                            .border_t_1()
                            .border_color(theme.border)
                            .child(self.render_status(cx)),
                    ),
            )
    }
}

impl Render for BreviKeyApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.reload_backup_form {
            self.reload_backup_form = false;
            self.load_backup_form(window, cx);
        }
        match self.screen {
            Screen::Locked => self.render_locked(cx).into_any_element(),
            Screen::Unlocked => self.render_unlocked(cx).into_any_element(),
        }
    }
}

fn main() {
    gpui_kit::application()
        .with_assets(AppAssets)
        .run(move |cx| {
            gpui_kit::init(cx);
            let bounds = Bounds::centered(None, size(px(980.), px(680.)), cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some("BreviKey".into()),
                    ..Default::default()
                }),
                ..Default::default()
            };
            gpui_kit::open_window(options, cx, |window, cx| {
                cx.new(|cx| BreviKeyApp::new(window, cx))
            })
            .detach_and_log_err(cx);
        });
}
