//! Prueba el asistente de Cloudflare contra una API simulada.

use std::sync::{Arc, Mutex};

use axum::{
    extract::{Request, State},
    http::StatusCode,
    response::IntoResponse,
    Json, Router,
};
use brevikey_core::cloudflare::{CfApi, SetupOptions, Zone};
use serde_json::{json, Value};

type Log = Arc<Mutex<Vec<(String, String, Value)>>>;

async fn handler(State(log): State<Log>, req: Request) -> impl IntoResponse {
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let bytes = axum::body::to_bytes(req.into_body(), 1 << 20)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    log.lock()
        .unwrap()
        .push((method.clone(), path.clone(), body.clone()));
    if auth != "Bearer cf-test-token" {
        return (
            StatusCode::UNAUTHORIZED,
            Json(
                json!({"success": false, "errors": [{"code": 10000, "message": "Authentication error"}]}),
            ),
        );
    }
    let ok = |r: Value| {
        (
            StatusCode::OK,
            Json(json!({"success": true, "errors": [], "result": r})),
        )
    };
    let created = |p: &str| {
        log.lock()
            .unwrap()
            .iter()
            .filter(|(m, pp, _)| m == "POST" && pp == p)
            .map(|x| x.2["name"].clone())
            .collect::<Vec<_>>()
    };
    match (method.as_str(), path.as_str()) {
        ("GET", "/accounts/acc1/access/service_tokens") => {
            let r: Vec<Value> = created("/accounts/acc1/access/service_tokens")
                .into_iter()
                .take(1)
                .map(|n| json!({"id": "st1", "name": n, "client_id": "cid.access"}))
                .collect();
            ok(json!(r))
        }
        ("POST", "/accounts/acc1/access/service_tokens/st1/rotate") => {
            ok(json!({"id": "st1", "client_secret": "rotated"}))
        }
        ("GET", "/accounts/acc1/access/policies") => {
            let r: Vec<Value> = created("/accounts/acc1/access/policies")
                .into_iter()
                .take(1)
                .map(|n| json!({"id": "pol1", "name": n}))
                .collect();
            ok(json!(r))
        }
        ("PUT", "/accounts/acc1/access/policies/pol1") => ok(json!({"id": "pol1"})),
        ("GET", "/user/tokens/verify") => ok(json!({"id": "tok123", "status": "active"})),
        ("GET", "/zones") => ok(
            json!([{"id": "z1", "name": "ejemplo.com", "account": {"id": "acc1", "name": "Mi cuenta"}}]),
        ),
        ("POST", "/accounts/acc1/r2/buckets") => ok(json!({"name": body["name"]})),
        ("GET", "/accounts/acc1/cfd_tunnel") => ok(json!([])),
        ("POST", "/accounts/acc1/cfd_tunnel") => {
            ok(json!({"id": "tun1", "name": body["name"], "token": "tunnel-token"}))
        }
        ("PUT", "/accounts/acc1/cfd_tunnel/tun1/configurations") => ok(json!({})),
        ("GET", "/zones/z1/dns_records") => ok(json!([])),
        ("POST", "/zones/z1/dns_records") => ok(json!({"id": "dns1"})),
        ("POST", "/accounts/acc1/access/service_tokens") => {
            ok(json!({"id": "st1", "client_id": "cid.access", "client_secret": "csecret"}))
        }
        ("POST", "/accounts/acc1/access/policies") => ok(json!({"id": "pol1"})),
        ("GET", "/accounts/acc1/access/apps") => ok(json!([])),
        ("POST", "/accounts/acc1/access/apps") => ok(json!({"id": "app1"})),
        ("GET", _) => ok(json!([])),
        _ => (
            StatusCode::NOT_FOUND,
            Json(json!({"success": false, "errors": [{"code": 7003, "message": "no route"}]})),
        ),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn setup_against_mock_api() {
    let log: Log = Arc::default();
    let app = Router::new().fallback(handler).with_state(log.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let res = tokio::task::spawn_blocking(move || {
        let bad = CfApi::with_base("otro", &base);
        assert!(bad.verify().is_err());

        let api = CfApi::with_base("cf-test-token", &base);
        let zones = api.zones().unwrap();
        assert_eq!(
            zones,
            vec![Zone {
                id: "z1".into(),
                name: "ejemplo.com".into(),
                account_id: "acc1".into()
            }]
        );
        let opts = SetupOptions {
            account_id: "acc1".into(),
            zone: zones[0].clone(),
            hostname: "keys.ejemplo.com".into(),
            bucket: "brevikey-backups".into(),
            local_port: 7878,
            access: true,
        };
        let mut steps = Vec::new();
        let r = api.run_setup(&opts, |m| steps.push(m.to_string())).unwrap();
        // Segunda pasada: rota el Service Token y reutiliza la política.
        let r2 = api.run_setup(&opts, |_| {}).unwrap();
        assert_eq!(r2.cloud.cf_access_client_id.as_deref(), Some("cid.access"));
        assert_eq!(r2.cloud.cf_access_client_secret.as_deref(), Some("rotated"));
        (r, steps)
    })
    .await
    .unwrap();

    let (r, steps) = res;
    assert!(steps.len() >= 5);
    assert_eq!(r.cloud.tunnel_id, "tun1");
    assert_eq!(r.cloud.tunnel_token, "tunnel-token");
    assert_eq!(r.cloud.public_url(), "https://keys.ejemplo.com");
    assert_eq!(r.cloud.cf_access_client_id.as_deref(), Some("cid.access"));
    match r.backup.unwrap() {
        brevikey_core::BackupConfig::CloudflareR2 {
            access_key_id,
            secret_access_key,
            account_id,
            ..
        } => {
            assert_eq!(access_key_id, "tok123");
            assert_eq!(account_id, "acc1");
            assert_eq!(secret_access_key.len(), 64);
        }
        _ => panic!(),
    }

    let log = log.lock().unwrap();
    let find = |m: &str, p: &str| {
        log.iter()
            .find(|(mm, pp, _)| mm == m && pp == p)
            .map(|x| x.2.clone())
    };
    let ingress = find("PUT", "/accounts/acc1/cfd_tunnel/tun1/configurations").unwrap();
    assert_eq!(
        ingress["config"]["ingress"][0]["hostname"],
        "keys.ejemplo.com"
    );
    assert_eq!(
        ingress["config"]["ingress"][1]["service"],
        "http_status:404"
    );
    let dns = find("POST", "/zones/z1/dns_records").unwrap();
    assert_eq!(dns["content"], "tun1.cfargotunnel.com");
    assert_eq!(dns["proxied"], true);
    let pol = find("POST", "/accounts/acc1/access/policies").unwrap();
    assert_eq!(pol["include"][0]["service_token"]["token_id"], "st1");
    let app = find("POST", "/accounts/acc1/access/apps").unwrap();
    assert_eq!(app["domain"], "keys.ejemplo.com");
    assert_eq!(app["policies"][0]["id"], "pol1");
    let count = |m: &str, p: &str| log.iter().filter(|(mm, pp, _)| mm == m && pp == p).count();
    assert_eq!(count("POST", "/accounts/acc1/access/service_tokens"), 1);
    assert_eq!(count("POST", "/accounts/acc1/access/policies"), 1);
    assert_eq!(count("PUT", "/accounts/acc1/access/policies/pol1"), 1);
}
