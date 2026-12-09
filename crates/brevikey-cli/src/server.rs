//! Transportes MCP: HTTP ("streamable HTTP" con respuestas JSON) para agentes
//! en otras máquinas, y stdio para agentes locales.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use brevikey_core::{backup::BackupClient, Scope, Vault};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::mcp::McpHandler;

#[derive(Clone)]
pub struct AppState {
    pub handler: McpHandler,
    /// Si es `false`, se rechaza cualquier petición con cabecera `Origin`
    /// (protección contra DNS rebinding desde navegadores).
    pub allow_browser_origins: bool,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route(
            "/mcp",
            post(mcp_post)
                .get(method_not_allowed)
                .delete(method_not_allowed),
        )
        .route(
            "/health",
            // `instance` permite a `brevikey server status` y a la GUI confirmar que es este proceso.
            get(|| async {
                Json(json!({"ok": true, "name": "brevikey", "instance": brevikey_core::daemon::instance_id()}))
            }),
        )
        .with_state(state)
}

async fn method_not_allowed() -> Response {
    (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")]).into_response()
}

fn unauthorized(msg: &str) -> Response {
    let mut r = (StatusCode::UNAUTHORIZED, Json(json!({"error": msg}))).into_response();
    r.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"brevikey\""),
    );
    r
}

async fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<Scope, Response> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .map(|s| s.trim().to_string());
    let Some(token) = token else {
        return Err(unauthorized(
            "falta la cabecera Authorization: Bearer <token>",
        ));
    };
    let vault = state.handler.vault.clone();
    let res = tokio::task::spawn_blocking(move || {
        let mut v = vault.lock().unwrap_or_else(|p| p.into_inner());
        v.authenticate(&token)
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())?;
    match res {
        Ok(Some(info)) => Ok(info.scope),
        Ok(None) => {
            // Frena intentos de fuerza bruta.
            tokio::time::sleep(Duration::from_millis(500)).await;
            Err(unauthorized("token inválido"))
        }
        Err(e) => Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()),
    }
}

async fn mcp_post(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    if headers.contains_key(header::ORIGIN) && !state.allow_browser_origins {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "origen no permitido"})),
        )
            .into_response();
    }
    let scope = match authenticate(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let msg: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":format!("JSON inválido: {e}")}})),
            )
                .into_response()
        }
    };
    let handler = state.handler.clone();
    let out = tokio::task::spawn_blocking(move || handler.handle(msg, scope)).await;
    match out {
        Ok(Some(resp)) => Json(resp).into_response(),
        Ok(None) => StatusCode::ACCEPTED.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn serve_http(
    state: AppState,
    addr: SocketAddr,
    vault: std::path::PathBuf,
    public_url: Option<String>,
) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    eprintln!(
        "BreviKey MCP escuchando en http://{}/mcp",
        listener.local_addr()?
    );
    let _announced = brevikey_core::daemon::announce(listener.local_addr()?, &vault, public_url)?;
    axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            shutdown_signal().await;
            eprintln!("\ncerrando servidor…");
        })
        .await?;
    Ok(())
}

/// Espera Ctrl+C o SIGTERM (lo que envía la GUI o systemd al detener el servidor),
/// así el túnel de cloudflared se cierra con él.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Sube un respaldo cada `every` si la bóveda cambió desde el último. Los
/// errores se avisan y se reintenta en la siguiente vuelta.
pub async fn auto_backup(vault: Arc<Mutex<Vault>>, every: Duration) {
    // Se parte del estado al arrancar: reiniciar el servidor no sube un respaldo idéntico.
    let mut last = {
        let v = vault.clone();
        tokio::task::spawn_blocking(move || v.lock().ok()?.encrypted_bytes().ok())
            .await
            .ok()
            .flatten()
    };
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    loop {
        tick.tick().await;
        let vault = vault.clone();
        let prev = last.take();
        let res = tokio::task::spawn_blocking(move || backup_if_changed(&vault, prev)).await;
        if let Ok((bytes, res)) = res {
            match res {
                Ok(Some(key)) => eprintln!("respaldo automático subido: {key}"),
                Ok(None) => {}
                Err(e) => eprintln!("respaldo automático falló: {e}"),
            }
            last = bytes;
        }
    }
}

/// Devuelve los bytes actuales (para comparar la próxima vez) y la clave subida,
/// o `None` si no hay respaldo configurado o no hubo cambios.
fn backup_if_changed(
    vault: &Mutex<Vault>,
    prev: Option<Vec<u8>>,
) -> (Option<Vec<u8>>, brevikey_core::Result<Option<String>>) {
    let (cfg, bytes) = {
        let mut v = vault.lock().unwrap_or_else(|p| p.into_inner());
        match v
            .backup_config()
            .and_then(|c| Ok((c, v.encrypted_bytes()?)))
        {
            Ok(x) => x,
            Err(e) => return (prev, Err(e)),
        }
    };
    let Some(cfg) = cfg else {
        return (None, Ok(None));
    };
    if prev.as_ref() == Some(&bytes) {
        return (Some(bytes), Ok(None));
    }
    let res = BackupClient::new(&cfg).and_then(|c| c.upload(&bytes));
    match res {
        Ok(key) => (Some(bytes), Ok(Some(key))),
        Err(e) => (prev, Err(e)),
    }
}

/// MCP por stdio: un mensaje JSON por línea. Tiene permisos completos porque
/// lo lanza el propio usuario en su máquina.
pub async fn serve_stdio(handler: McpHandler) -> anyhow::Result<()> {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut out = tokio::io::stdout();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => {
                let h = handler.clone();
                tokio::task::spawn_blocking(move || h.handle(msg, Scope::ReadWrite)).await?
            }
            Err(e) => Some(
                json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":e.to_string()}}),
            ),
        };
        if let Some(r) = resp {
            let mut s = serde_json::to_string(&r)?;
            s.push('\n');
            out.write_all(s.as_bytes()).await?;
            out.flush().await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use brevikey_core::{crypto::KdfParams, Vault};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    async fn send(
        app: &Router,
        token: Option<&str>,
        origin: bool,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut req = Request::post("/mcp").header("content-type", "application/json");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        if origin {
            req = req.header("origin", "https://evil.example");
        }
        let resp = app
            .clone()
            .oneshot(req.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[test]
    fn auto_backup_skips_unconfigured_and_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let v = Vault::init_with_kdf(
            &dir.path().join("v.bkv"),
            "pw",
            KdfParams::new_insecure_for_tests(),
        )
        .unwrap();
        let vault = Mutex::new(v);
        let (bytes, r) = backup_if_changed(&vault, None);
        assert!(bytes.is_none() && matches!(r, Ok(None)));

        let cfg = brevikey_core::BackupConfig::CloudflareR2 {
            account_id: "a".into(),
            bucket: "b".into(),
            access_key_id: "k".into(),
            secret_access_key: "s".into(),
            prefix: "p/".into(),
        };
        vault.lock().unwrap().set_backup_config(Some(cfg)).unwrap();
        let current = vault.lock().unwrap().encrypted_bytes().unwrap();
        // Sin cambios no sube nada (y por eso no toca la red).
        let (bytes, r) = backup_if_changed(&vault, Some(current.clone()));
        assert_eq!(bytes, Some(current));
        assert!(matches!(r, Ok(None)));
    }

    #[tokio::test]
    async fn http_auth_and_tools() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::init_with_kdf(
            &dir.path().join("v.bkv"),
            "pw",
            KdfParams::new_insecure_for_tests(),
        )
        .unwrap();
        let (_, ro) = v.create_token("ro", Scope::Read).unwrap();
        let (_, rw) = v.create_token("rw", Scope::ReadWrite).unwrap();
        let handler = McpHandler::new(v);
        let vault = handler.vault.clone();
        let app = router(AppState {
            handler: handler.clone(),
            allow_browser_origins: false,
        });

        let list = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
        assert_eq!(
            send(&app, None, false, list.clone()).await.0,
            StatusCode::UNAUTHORIZED
        );
        let t = std::time::Instant::now();
        assert_eq!(
            send(&app, Some("bk_malo"), false, list.clone()).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert!(
            t.elapsed() >= Duration::from_millis(500),
            "sin retardo ante token inválido"
        );
        assert_eq!(
            send(&app, Some(&rw), true, list.clone()).await.0,
            StatusCode::FORBIDDEN
        );

        let (s, b) = send(&app, Some(&ro), false, list.clone()).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b["result"]["tools"].as_array().unwrap().len(), 2);
        let (_, b) = send(&app, Some(&rw), false, list).await;
        assert_eq!(b["result"]["tools"].as_array().unwrap().len(), 5);

        let notif = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
        assert_eq!(
            send(&app, Some(&ro), false, notif).await.0,
            StatusCode::ACCEPTED
        );

        let add = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"add_secret","arguments":{"name":"DB","value":"valor-db"}}});
        let (_, b) = send(&app, Some(&ro), false, add.clone()).await;
        assert_eq!(
            b["result"]["isError"], true,
            "un token de lectura no debe escribir"
        );
        let (_, b) = send(&app, Some(&rw), false, add).await;
        assert_eq!(b["result"]["isError"], false);

        let get = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_secret","arguments":{"name":"DB"}}});
        let (_, b) = send(&app, Some(&ro), false, get.clone()).await;
        assert_eq!(b["result"]["isError"], false);
        let got: Value =
            serde_json::from_str(b["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(got["value"], "valor-db");

        vault.lock().unwrap().revoke_token("rw").unwrap();
        assert_eq!(
            send(&app, Some(&rw), false, get.clone()).await.0,
            StatusCode::UNAUTHORIZED
        );

        // Con --allow-browser-origins se acepta Origin.
        let open = router(AppState {
            handler,
            allow_browser_origins: true,
        });
        assert_eq!(send(&open, Some(&ro), true, get).await.0, StatusCode::OK);
    }
}
