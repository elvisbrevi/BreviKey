//! Interfaz de escritorio de BreviKey, hecha con gpui (vía GPUI Kit).

use std::path::PathBuf;
use std::time::Duration;

use brevikey_core::{
    backup::BackupClient, paths, BackupConfig, EntrySummary, EntryUpdate, NewEntry, Vault,
};
use gpui_kit::component::button::*;
use gpui_kit::component::input::{Input, InputEvent, InputState, Textarea, TextareaState};
use gpui_kit::component::*;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

/// Segundos tras los que se limpia el portapapeles después de copiar.
const CLIPBOARD_CLEAR_SECS: u64 = 30;

enum Screen {
    Locked,
    Unlocked,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pane {
    Empty,
    View,
    Edit,
    New,
    Backup,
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
    f_value: Entity<TextareaState>,

    // Respaldo.
    b_account: Entity<InputState>,
    b_bucket: Entity<InputState>,
    b_key: Entity<InputState>,
    b_secret: Entity<InputState>,
    b_prefix: Entity<InputState>,
    busy: bool,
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
        let f_value = cx.new(|cx| {
            TextareaState::new(window, cx)
                .placeholder("Texto a cifrar")
                .auto_grow(4, 12)
        });
        let mut subs = Vec::new();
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
            b_account: input(window, cx, "Account ID de Cloudflare", false),
            b_bucket: input(window, cx, "Bucket", false),
            b_key: input(window, cx, "Access Key ID", false),
            b_secret: input(window, cx, "Secret Access Key", true),
            b_prefix: input(window, cx, "brevikey/", false),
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
            if pw.chars().count() < 8 {
                self.set_status("Usa al menos 8 caracteres", true);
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
                for s in [&self.password, &self.password_confirm] {
                    s.update(cx, |s, cx| s.set_value("", window, cx));
                }
                self.refresh();
                self.load_backup_form(window, cx);
            }
            Err(e) => self.set_status(e.to_string(), true),
        }
        cx.notify();
    }

    fn lock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.vault = None;
        self.master = zeroize::Zeroizing::new(String::new());
        self.entries.clear();
        self.selected = None;
        self.revealed = None;
        self.pane = Pane::Empty;
        self.screen = Screen::Locked;
        self.clear_form(window, cx);
        self.b_secret
            .update(cx, |s, cx| s.set_value("", window, cx));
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
        self.f_value
            .update(cx, |s, cx| s.set_value(e.value.clone(), window, cx));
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
                    value: Some(value),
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
        if let Some(Some(BackupConfig::CloudflareR2 {
            account_id,
            bucket,
            access_key_id,
            secret_access_key,
            prefix,
        })) = self.report(r)
        {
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
        BackupConfig::CloudflareR2 {
            account_id: val(&self.b_account),
            bucket: val(&self.b_bucket),
            access_key_id: val(&self.b_key),
            secret_access_key: val(&self.b_secret),
            prefix: if prefix.is_empty() {
                brevikey_core::default_prefix()
            } else {
                prefix
            },
        }
    }

    fn save_backup_config(&mut self, cx: &mut Context<Self>) -> bool {
        let cfg = self.backup_form(cx);
        if let BackupConfig::CloudflareR2 {
            account_id,
            bucket,
            access_key_id,
            secret_access_key,
            ..
        } = &cfg
        {
            if [account_id, bucket, access_key_id, secret_access_key]
                .iter()
                .any(|s| s.is_empty())
            {
                self.set_status("Completa todos los campos de R2", true);
                cx.notify();
                return false;
            }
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
                let master = this.master.clone();
                let res = r.and_then(|bytes| match this.vault.as_mut() {
                    Some(v) => v.replace_with(&bytes, &master),
                    None => Ok(()),
                });
                match res {
                    Ok(()) => {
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
        let theme = cx.theme();
        div().size_full().flex().items_center().justify_center().bg(theme.background).child(
            div()
                .w(px(380.))
                .v_flex()
                .gap_3()
                .p_6()
                .border_1()
                .border_color(theme.border)
                .rounded_lg()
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
                let active = self.selected.as_deref() == Some(&e.id) && self.pane != Pane::Backup;
                div()
                    .id(SharedString::from(format!("entry-{}", e.id)))
                    .v_flex()
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .cursor_pointer()
                    .when(active, |d| d.bg(theme.accent))
                    .hover(|d| d.bg(theme.accent))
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
            .h_full()
            .v_flex()
            .gap_2()
            .p_3()
            .border_r_1()
            .border_color(theme.border)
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
                        Button::new("lock")
                            .ghost()
                            .small()
                            .label("Bloquear")
                            .on_click(cx.listener(|this, _, window, cx| this.lock(window, cx))),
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
                Button::new("new")
                    .primary()
                    .label("+ Nuevo")
                    .on_click(cx.listener(|this, _, window, cx| this.start_new(window, cx))),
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
            "Nuevo texto cifrado"
        } else {
            "Editar"
        };
        div()
            .v_flex()
            .gap_3()
            .child(div().text_xl().font_weight(FontWeight::BOLD).child(title))
            .child(Self::field("Nombre (único)", cx))
            .child(Input::new(&self.f_name))
            .child(Self::field("Descripción", cx))
            .child(Input::new(&self.f_desc))
            .child(Self::field("Texto a cifrar", cx))
            .child(Textarea::new(&self.f_value))
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("save")
                            .primary()
                            .label("Guardar")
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
                    .child(Button::new("p-r2").primary().label("Cloudflare R2"))
                    .child(Button::new("p-s3").outline().disabled(true).label("AWS S3 · próximamente")),
            )
            .child(Self::field("Account ID", cx))
            .child(Input::new(&self.b_account))
            .child(Self::field("Bucket", cx))
            .child(Input::new(&self.b_bucket))
            .child(Self::field("Access Key ID", cx))
            .child(Input::new(&self.b_key))
            .child(Self::field("Secret Access Key", cx))
            .child(Input::new(&self.b_secret).mask_toggle())
            .child(Self::field("Prefijo dentro del bucket", cx))
            .child(Input::new(&self.b_prefix))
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
                    "Tu bóveda está vacía. Pulsa «+ Nuevo» para guardar tu primer texto."
                } else {
                    "Selecciona un elemento de la lista."
                })
                .into_any_element(),
            Pane::View => self.render_view(cx),
            Pane::Edit | Pane::New => self.render_form(cx),
            Pane::Backup => self.render_backup(cx),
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
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        match self.screen {
            Screen::Locked => self.render_locked(cx).into_any_element(),
            Screen::Unlocked => self.render_unlocked(cx).into_any_element(),
        }
    }
}

fn main() {
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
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
