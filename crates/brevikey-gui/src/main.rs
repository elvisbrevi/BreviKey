//! Interfaz de escritorio de BreviKey, hecha con gpui (vía GPUI Kit).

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

// Íconos que no vienen en el conjunto por defecto de GPUI Kit.
gpui_kit::assets::icon_assets!(ExtraIcons, [Monitor]);

/// Íconos por defecto más `ExtraIcons`, sin embeber el catálogo completo (~7 MB).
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

/// Segundos tras los que se limpia el portapapeles después de copiar.
const CLIPBOARD_CLEAR_SECS: u64 = 30;

#[derive(PartialEq)]
enum Screen {
    Locked,
    Unlocked,
}

/// Tema de la interfaz. Por defecto sigue al sistema; la elección se guarda en la carpeta de
/// datos de BreviKey (si no se puede escribir, se usa el del sistema la próxima vez).
#[derive(Clone, Copy, PartialEq, Eq)]
enum ThemePref {
    System,
    Light,
    Dark,
}

impl ThemePref {
    fn file() -> PathBuf {
        paths::home_dir().join("tema-gui")
    }

    fn load() -> Self {
        match std::fs::read_to_string(Self::file())
            .as_deref()
            .map(str::trim)
        {
            Ok("claro") => Self::Light,
            Ok("oscuro") => Self::Dark,
            _ => Self::System,
        }
    }

    fn save(self) {
        let key = match self {
            Self::System => "sistema",
            Self::Light => "claro",
            Self::Dark => "oscuro",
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
            Self::System => "Tema: del sistema",
            Self::Light => "Tema: claro",
            Self::Dark => "Tema: oscuro",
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

    // Pantalla de desbloqueo / creación.
    password: Entity<InputState>,
    password_confirm: Entity<InputState>,

    // Pantalla principal.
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

    // Cambio de contraseña maestra.
    pw_old: Entity<InputState>,
    pw_new: Entity<InputState>,
    pw_confirm: Entity<InputState>,

    // Respaldo. Con `b_s3`, `b_account` guarda la región de AWS.
    b_s3: bool,
    b_account: Entity<InputState>,
    b_bucket: Entity<InputState>,
    b_key: Entity<InputState>,
    b_secret: Entity<InputState>,
    b_prefix: Entity<InputState>,
    busy: bool,
    reload_backup_form: bool,
    b_restore_pw: Entity<InputState>,

    // Asistente de Cloudflare.
    cf_token: Entity<InputState>,
    cf_sub: Entity<InputState>,
    cf_zones: Vec<Zone>,
    cf_zone: Option<usize>,
    cf_log: Vec<String>,
    cloud: Option<CloudSetup>,
    /// Conexión fija del servidor (URL + token): la misma siempre, para mostrar y copiar.
    connection: Option<brevikey_core::daemon::Connection>,
    /// Servidor MCP en segundo plano (compartido con `brevikey server`), si está encendido.
    server: Option<brevikey_core::daemon::ServerInfo>,
    server_busy: bool,
    /// Sube con cada encendido/apagado: un sondeo iniciado antes no pisa el resultado.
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
        let password = input(window, cx, "Contraseña maestra", true);
        let password_confirm = input(window, cx, "Repite la contraseña", true);
        // El valor puede ser cualquier dato (clave, usuario, ID…), pero se oculta como una contraseña.
        let f_value = input(window, cx, "Valor privado", true);
        let theme_pref = ThemePref::load();
        theme_pref.apply(window, cx);
        let mut subs = vec![cx.observe_window_appearance(window, |this, window, cx| {
            if this.theme_pref == ThemePref::System {
                ThemePref::System.apply(window, cx);
            }
        })];
        // Refleja si el servidor se encendió o apagó desde el CLI.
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
            search: input(window, cx, "Buscar…", false),
            f_name: input(window, cx, "NOMBRE_UNICO", false),
            f_desc: input(window, cx, "Descripción: qué es y para qué sirve", false),
            f_value,
            theme_pref,
            pw_old: input(window, cx, "Contraseña actual", true),
            pw_new: input(window, cx, "Nueva contraseña", true),
            pw_confirm: input(window, cx, "Repite la nueva contraseña", true),
            b_s3: false,
            b_account: input(
                window,
                cx,
                "Account ID de Cloudflare o región de AWS",
                false,
            ),
            b_bucket: input(window, cx, "Bucket", false),
            b_key: input(window, cx, "Access Key ID", false),
            b_secret: input(window, cx, "Secret Access Key", true),
            b_prefix: input(window, cx, "brevikey/", false),
            reload_backup_form: false,
            b_restore_pw: input(
                window,
                cx,
                "Contraseña del respaldo (solo si es distinta a la actual)",
                true,
            ),
            cf_token: input(window, cx, "Pega aquí el token de Cloudflare", true),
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

    // ----- Desbloqueo ----------------------------------------------------

    fn unlock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let pw = zeroize::Zeroizing::new(self.password.read(cx).value().to_string());
        if pw.is_empty() {
            self.set_status("Escribe la contraseña", true);
            cx.notify();
            return;
        }
        let creating = !self.path.exists();
        let result = if creating {
            let confirm = self.password_confirm.read(cx).value().to_string();
            if *pw != confirm {
                self.set_status("Las contraseñas no coinciden", true);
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
                    // Primera vez: llevar directo al asistente de acceso remoto.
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

    // ----- Secretos -------------------------------------------------------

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
        // El valor no se carga: no se expone en pantalla y el campo de una línea no puede
        // dañar valores antiguos con saltos de línea. Vacío = se mantiene el actual.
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
                "Guardado"
            } else {
                "Actualizado"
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
            self.set_status(format!("Eliminado: {}", e.name), false);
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
                "Copiado «{}». Se limpiará del portapapeles en {CLIPBOARD_CLEAR_SECS} s",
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

    // ----- Respaldo -------------------------------------------------------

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

    /// Al cambiar de proveedor se vacían los campos: las credenciales de uno no sirven en el otro.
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
        // La contraseña actual y el largo mínimo los valida el núcleo.
        if *new != *confirm {
            self.set_status("Las contraseñas nuevas no coinciden", true);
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
                "Contraseña cambiada. Los respaldos anteriores siguen usando la contraseña antigua.",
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
            self.set_status("Completa todos los campos del respaldo", true);
            cx.notify();
            return false;
        }
        let Some(v) = self.vault.as_mut() else {
            return false;
        };
        let r = v.set_backup_config(Some(cfg));
        let ok = self.report(r).is_some();
        if ok {
            self.set_status(
                "Configuración de respaldo guardada (cifrada en la bóveda)",
                false,
            );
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
        self.set_status("Subiendo respaldo…", false);
        cx.notify();
        let task = cx
            .background_executor()
            .spawn(async move { BackupClient::new(&cfg)?.upload(&bytes) });
        cx.spawn(async move |this, cx| {
            let r = task.await;
            let _ = this.update(cx, |this, cx| {
                this.busy = false;
                match r {
                    Ok(key) => this.set_status(format!("Respaldo subido: {key}"), false),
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
                "Se reemplazará la bóveda actual por el último respaldo. Pulsa de nuevo para confirmar.",
                true,
            );
            cx.notify();
            return;
        }
        self.confirm_restore = false;
        let cfg = self.backup_form(cx);
        let restore_pw = self.b_restore_pw.read(cx).value().to_string();
        self.busy = true;
        self.set_status("Descargando respaldo…", false);
        cx.notify();
        let task = cx
            .background_executor()
            .spawn(async move { BackupClient::new(&cfg)?.download(None) });
        cx.spawn(async move |this, cx| {
            let r = task.await;
            let _ = this.update(cx, |this, cx| {
                this.busy = false;
                // El respaldo puede venir de antes de un cambio de contraseña.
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
                        // A partir de ahora la contraseña maestra es la del respaldo.
                        this.master = pw;
                        this.reload_backup_form = true;
                        this.refresh();
                        this.selected = None;
                        this.set_status(
                            "Respaldo restaurado (la bóveda anterior quedó como .prev)",
                            false,
                        );
                    }
                    Err(e) => this.set_status(format!("No se pudo restaurar: {e}"), true),
                }
                cx.notify();
            });
        })
        .detach();
    }

    // ----- Asistente de Cloudflare ---------------------------------------

    fn cf_find_zones(&mut self, cx: &mut Context<Self>) {
        let token = self.cf_token.read(cx).value().trim().to_string();
        if token.is_empty() {
            return self.set_status("Primero pega el token de Cloudflare", true);
        }
        self.busy = true;
        self.set_status("Consultando tu cuenta de Cloudflare…", false);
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
                        "Tu cuenta no tiene dominios activos. Agrega uno en Cloudflare y vuelve a intentarlo.",
                        true,
                    ),
                    Ok(z) => {
                        this.cf_zone = (z.len() == 1).then_some(0);
                        this.cf_zones = z;
                        this.set_status("Token válido. Elige el dominio.", false);
                    }
                    Err(e) => this.set_status(format!("Token no válido: {e}"), true),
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
            return self.set_status("Elige un dominio", true);
        };
        let zone = self.cf_zones[i].clone();
        let token = self.cf_token.read(cx).value().trim().to_string();
        let opts = SetupOptions {
            account_id: zone.account_id.clone(),
            zone,
            hostname,
            bucket: cloudflare::DEFAULT_BUCKET.into(),
            local_port: cloudflare::DEFAULT_PORT,
            access: true,
        };
        self.busy = true;
        self.cf_log.clear();
        self.set_status("Configurando Cloudflare… puede tardar un minuto", false);
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            let mut log = Vec::new();
            let r = CfApi::new(&token).run_setup(&opts, |m| log.push(m.to_string()));
            if r.is_ok() {
                match brevikey_core::cloudflared::ensure() {
                    Ok(p) => log.push(format!("cloudflared listo en {}", p.display())),
                    Err(e) => log.push(format!("Aviso: {e}")),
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
                            // No pisar un respaldo en AWS S3 que el usuario ya eligió.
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
                            this.set_status(format!("Listo: {}", res.cloud.public_url()), false);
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

    /// Comando fijo para agregar el MCP en otras máquinas (se calcula una vez por sesión).
    /// Recalcula el comando con el token actual y el servidor encendido. Se llama al
    /// desbloquear, al cambiar el estado del servidor y en el sondeo de 5 s (así un token
    /// revocado desde el CLI se actualiza solo); nunca desde el render.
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

    /// Consulta el estado real (puede haberse encendido o apagado desde el CLI).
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
                Some(i) => format!("Servidor MCP encendido en {}", i.url()),
                None => "Servidor MCP apagado".into(),
            },
            false,
        );
        self.server = info;
        self.load_connection();
    }

    /// Enciende o apaga el servidor MCP en segundo plano. Sigue encendido aunque se cierre
    /// o bloquee la app, igual que con `brevikey server on`.
    fn toggle_server(&mut self, cx: &mut Context<Self>) {
        if self.server_busy {
            return;
        }
        let turn_on = self.server.is_none();
        let cli = Self::cli_path();
        if turn_on && cli.is_none() {
            return self.set_status(
                "No encuentro el comando `brevikey`. Instálalo para poder encender el servidor.",
                true,
            );
        }
        let path = self.path.clone();
        let master = self.master.clone();
        self.server_busy = true;
        self.server_epoch += 1;
        self.set_status(
            if turn_on {
                "Encendiendo servidor…"
            } else {
                "Apagando servidor…"
            },
            false,
        );
        let task = cx.background_executor().spawn(async move {
            if !turn_on {
                return brevikey_core::daemon::stop()
                    .map(|_| None)
                    .map_err(|e| e.to_string());
            }
            // Errores a un archivo y no a una tubería: en Windows el servidor heredaría la
            // tubería y esta espera no terminaría hasta apagarlo.
            let err_path = paths::home_dir().join("server-on.err");
            let err_file = std::fs::File::create(&err_path).map_err(|e| e.to_string())?;
            let status = std::process::Command::new(cli.expect("comprobado arriba"))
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
                    Err(e) => this.set_status(format!("Servidor MCP: {e}"), true),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// URL fija y comando para agregar el MCP en otra máquina, con botón para copiar.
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
                    "URL del servidor (temporal)"
                } else {
                    "URL del servidor"
                },
                cx,
            ))
            .child(mono(conn.url.clone()))
            .child(Self::field(
                if conn.public {
                    "En cada máquina remota, agrega el MCP a Claude Code con"
                } else {
                    "En esta máquina, agrega el MCP a Claude Code con"
                },
                cx,
            ))
            .child(mono(cmd.clone()))
            .child(
                div().flex().gap_2().child(
                    Button::new("copy-conn")
                        .primary()
                        .label("Copiar comando")
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(cmd.clone()));
                            this.set_status("Comando copiado", false);
                            cx.notify();
                        })),
                ),
            )
            .when_some(conn.warning(), |d, w| {
                d.child(
                    div()
                        .text_sm()
                        .text_color(theme.muted_foreground)
                        .child(format!("Aviso: {w}")),
                )
            })
            .into_any_element()
    }

    fn server_label(&self) -> &'static str {
        match (self.server_busy, &self.server) {
            (true, _) => "Servidor MCP: …",
            (false, Some(_)) => "● Servidor MCP encendido",
            (false, None) => "○ Servidor MCP apagado",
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
                "Pulsa para apagarlo"
            } else {
                "Pulsa para encenderlo: los agentes conectados podrán leer tus variables"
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
            .child(div().text_xl().font_weight(FontWeight::BOLD).child("Acceso remoto para agentes"))
            .child(div().text_sm().text_color(muted).child(
                "Configura todo en tu cuenta de Cloudflare: túnel, dominio, Access y respaldos en R2. \
                 Las demás máquinas no necesitan instalar nada.",
            ));

        if let Some(cloud) = self.cloud.clone() {
            col = col
                .child(div().child(format!("✅ Configurado en {}", cloud.public_url())))
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .child(
                            Button::new("to-server")
                                .primary()
                                .label("Ver URL y comando")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.pane = Pane::Server;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Button::new("redo")
                                .ghost()
                                .label("Volver a configurar")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.cloud = None;
                                    cx.notify();
                                })),
                        ),
                );
            if !self.cf_log.is_empty() {
                col = col.child(mono(self.cf_log.join("\n")));
            }
            return col.into_any_element();
        }

        col = col
            .child(Self::field("Paso 1 · Inicia sesión en Cloudflare y crea el token (ya va con los permisos justos)", cx))
            .child(div().flex().child(
                Button::new("open-cf")
                    .outline()
                    .label("Abrir Cloudflare")
                    .on_click(cx.listener(|_, _, _, cx| cx.open_url(&cloudflare::token_template_url()))),
            ))
            .child(Self::field("Paso 2 · Pega el token", cx))
            .child(Input::new(&self.cf_token).mask_toggle())
            .child(div().flex().child(
                Button::new("zones")
                    .outline()
                    .loading(self.busy && self.cf_zones.is_empty())
                    .label("Buscar mis dominios")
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
                .child(Self::field("Paso 3 · Elige el dominio y el subdominio", cx))
                .child(div().flex().flex_wrap().gap_2().children(buttons))
                .child(Input::new(&self.cf_sub))
                .when(!host.is_empty(), |d| {
                    d.child(div().text_sm().child(format!("Dirección: https://{host}")))
                })
                .child(
                    div().flex().child(
                        Button::new("run-cf")
                            .primary()
                            .loading(self.busy)
                            .label("Configurar todo")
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
                            "Crea tu bóveda: elige una contraseña maestra. No se puede recuperar si la olvidas."
                        } else {
                            "Escribe tu contraseña maestra para desbloquear."
                        }),
                )
                .child(Input::new(&self.password).mask_toggle())
                .children(creating.then(|| Input::new(&self.password_confirm)))
                .child(
                    Button::new("unlock")
                        .primary()
                        .label(if creating { "Crear bóveda" } else { "Desbloquear" })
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
                                "(sin descripción)".to_string()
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
                                .label("Bloquear")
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
                                .child("Sin resultados"),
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
                    .label("+ Nueva")
                    .on_click(cx.listener(|this, _, window, cx| this.start_new(window, cx))),
            )
            .child(
                Button::new("cloud")
                    .outline()
                    .label("Acceso remoto (Cloudflare)")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.pane = Pane::Cloud;
                        this.status = None;
                        cx.notify();
                    })),
            )
            .child(
                Button::new("backup")
                    .outline()
                    .label("Respaldo en la nube")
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
                    .label("Cambiar contraseña maestra")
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
                    .child(Self::field("Descripción", cx))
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
                    .child(Self::field("Valor", cx))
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
                                "Ocultar"
                            } else {
                                "Mostrar"
                            })
                            .on_click(cx.listener(|this, _, _, cx| this.toggle_reveal(cx))),
                    )
                    .child(
                        Button::new("copy")
                            .primary()
                            .label("Copiar")
                            .on_click(cx.listener(|this, _, _, cx| this.copy(cx))),
                    )
                    .child(
                        Button::new("edit").outline().label("Editar").on_click(
                            cx.listener(|this, _, window, cx| this.start_edit(window, cx)),
                        ),
                    )
                    .child(
                        Button::new("delete")
                            .danger()
                            .label(if self.confirm_delete {
                                "¿Seguro? Eliminar"
                            } else {
                                "Eliminar"
                            })
                            .on_click(cx.listener(|this, _, _, cx| this.delete(cx))),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child(format!(
                        "ID {} · creado {} · actualizado {}",
                        e.id,
                        e.created_at.format("%Y-%m-%d %H:%M"),
                        e.updated_at.format("%Y-%m-%d %H:%M")
                    )),
            )
            .into_any_element()
    }

    fn render_form(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let title = if self.pane == Pane::New {
            "Nueva variable"
        } else {
            "Editar variable"
        };
        div()
            .v_flex()
            .gap_3()
            .child(div().text_xl().font_weight(FontWeight::BOLD).child(title))
            .child(Self::field("Nombre (único)", cx))
            .child(Input::new(&self.f_name))
            .child(Self::field("Descripción", cx))
            .child(Input::new(&self.f_desc))
            .child(
                div()
                    .flex()
                    .justify_between()
                    .child(Self::field(
                        if self.pane == Pane::New {
                            "Valor (se guarda cifrado y oculto)"
                        } else {
                            "Nuevo valor (déjalo vacío para mantener el actual)"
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
                            .label("Guardar")
                            .disabled(
                                self.f_value.read(cx).value().chars().count() > MAX_VALUE_CHARS,
                            )
                            .on_click(cx.listener(|this, _, window, cx| this.save(window, cx))),
                    )
                    .child(
                        Button::new("cancel")
                            .ghost()
                            .label("Cancelar")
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
            .child(div().text_xl().font_weight(FontWeight::BOLD).child("Respaldo en la nube"))
            .child(
                div()
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child("Se sube el archivo de la bóveda ya cifrado: el proveedor nunca ve tus datos en claro."),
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
            .child(Self::field(if self.b_s3 { "Región (p. ej. us-east-1)" } else { "Account ID" }, cx))
            .child(Input::new(&self.b_account))
            .child(Self::field("Bucket", cx))
            .child(Input::new(&self.b_bucket))
            .child(Self::field("Access Key ID", cx))
            .child(Input::new(&self.b_key))
            .child(Self::field("Secret Access Key", cx))
            .child(Input::new(&self.b_secret).mask_toggle())
            .child(Self::field("Prefijo dentro del bucket", cx))
            .child(Input::new(&self.b_prefix))
            .child(Self::field("Para restaurar un respaldo hecho con otra contraseña", cx))
            .child(Input::new(&self.b_restore_pw).mask_toggle())
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("b-save")
                            .outline()
                            .label("Guardar configuración")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.save_backup_config(cx);
                            })),
                    )
                    .child(
                        Button::new("b-now")
                            .primary()
                            .loading(self.busy)
                            .label("Respaldar ahora")
                            .on_click(cx.listener(|this, _, _, cx| this.backup_now(cx))),
                    )
                    .child(
                        Button::new("b-restore")
                            .danger()
                            .label(if self.confirm_restore { "Confirmar restauración" } else { "Restaurar último" })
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
            .child(div().text_xl().font_weight(FontWeight::BOLD).child("Servidor MCP"))
            .child(div().text_sm().text_color(theme.muted_foreground).child(
                "Mientras está encendido, los agentes de otras máquinas usan tus variables con solo \
                 agregar este MCP: no instalan nada. Sigue encendido aunque cierres la app.",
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
                    .child("Contraseña maestra"),
            )
            .child(div().text_sm().text_color(theme.muted_foreground).child(
                "Vuelve a cifrar la clave de la bóveda. Tus textos y tokens de agente no cambian.",
            ))
            .child(Self::field("Contraseña actual", cx))
            .child(Input::new(&self.pw_old).mask_toggle())
            .child(Self::field("Nueva contraseña", cx))
            .child(Input::new(&self.pw_new).mask_toggle())
            .child(Self::field("Repite la nueva contraseña", cx))
            .child(Input::new(&self.pw_confirm).mask_toggle())
            .child(
                div().flex().child(
                    Button::new("pw-save")
                        .primary()
                        .label("Cambiar contraseña")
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
                    "Tu bóveda está vacía. Pulsa «+ Nueva» para guardar tu primera variable."
                } else {
                    "Selecciona un elemento de la lista."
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
