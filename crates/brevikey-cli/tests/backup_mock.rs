//! Prueba `brevikey backup now/list/restore` contra un S3 simulado (R2 y AWS).

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::{
    body::Bytes,
    extract::{Path as UrlPath, Query, State},
    http::StatusCode,
    routing::get,
    Router,
};

type Store = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;

async fn put(State(s): State<Store>, UrlPath((b, k)): UrlPath<(String, String)>, body: Bytes) {
    s.lock().unwrap().insert(format!("{b}/{k}"), body.to_vec());
}

async fn fetch(
    State(s): State<Store>,
    UrlPath((b, k)): UrlPath<(String, String)>,
) -> Result<Vec<u8>, StatusCode> {
    s.lock()
        .unwrap()
        .get(&format!("{b}/{k}"))
        .cloned()
        .ok_or(StatusCode::NOT_FOUND)
}

async fn list(
    State(s): State<Store>,
    UrlPath(b): UrlPath<String>,
    Query(q): Query<BTreeMap<String, String>>,
) -> String {
    let prefix = format!("{b}/{}", q.get("prefix").cloned().unwrap_or_default());
    let items: String = s
        .lock()
        .unwrap()
        .iter()
        .filter(|(k, _)| k.starts_with(&prefix))
        .map(|(k, v)| {
            format!(
                "<Contents><Key>{}</Key><LastModified>2026-12-08T00:00:00.000Z</LastModified><ETag>\"x\"</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Contents>",
                &k[b.len() + 1..],
                v.len()
            )
        })
        .collect();
    format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>{b}</Name><IsTruncated>false</IsTruncated>{items}</ListBucketResult>")
}

fn run(home: &Path, endpoint: &str, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_brevikey"))
        .args(args)
        .env("BREVIKEY_HOME", home)
        .env_remove("BREVIKEY_VAULT")
        .env("BREVIKEY_PASSWORD", "clave-de-prueba")
        .env("BREVIKEY_R2_ENDPOINT", endpoint)
        .env("BREVIKEY_S3_ENDPOINT", endpoint)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "brevikey {args:?} falló: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn backup_now_list_restore() {
    let store = Store::default();
    let app = Router::new()
        .route("/{bucket}/", get(list))
        .route("/{bucket}/{*key}", get(fetch).put(put))
        .with_state(store.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    tokio::task::spawn_blocking(move || {
        let a = tempfile::tempdir().unwrap();
        let a = a.path();
        let creds = ["--access-key-id", "k", "--secret-access-key", "s"];
        run(a, &ep, &["init"]);
        run(a, &ep, &["add", "K", "-v", "uno"]);

        // R2: respaldo, lista y restauración sobre la bóveda existente.
        let r2 = [
            &[
                "backup",
                "config",
                "r2",
                "--account-id",
                "acc",
                "--bucket",
                "r2b",
            ][..],
            &creds,
        ]
        .concat();
        run(a, &ep, &r2);
        run(a, &ep, &["backup", "now"]);
        let list: serde_json::Value =
            serde_json::from_str(&run(a, &ep, &["--json", "backup", "list"])).unwrap();
        let keys: Vec<&str> = list
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["key"].as_str().unwrap())
            .collect();
        assert_eq!(keys.len(), 2, "{keys:?}");
        assert!(keys.contains(&"brevikey/latest.bkv"));
        run(a, &ep, &["add", "K2", "-v", "dos"]);
        run(a, &ep, &["backup", "restore", "-y"]);
        assert!(!run(a, &ep, &["list"]).contains("K2"));

        // AWS S3: respaldo y restauración en una máquina sin bóveda.
        let s3 = [
            &[
                "backup",
                "config",
                "s3",
                "--region",
                "us-east-1",
                "--bucket",
                "s3b",
            ][..],
            &creds,
        ]
        .concat();
        run(a, &ep, &s3);
        run(a, &ep, &["backup", "now"]);
        let b = tempfile::tempdir().unwrap();
        let restore = [
            &[
                "backup",
                "restore",
                "-y",
                "s3",
                "--region",
                "us-east-1",
                "--bucket",
                "s3b",
            ][..],
            &creds,
        ]
        .concat();
        run(b.path(), &ep, &restore);
        assert_eq!(run(b.path(), &ep, &["get", "K"]), "uno");
    })
    .await
    .unwrap();
    assert!(store
        .lock()
        .unwrap()
        .keys()
        .any(|k| k.starts_with("s3b/brevikey/vault-")));
}
