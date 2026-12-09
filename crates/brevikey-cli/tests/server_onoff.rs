//! `brevikey server on|status|off` con el binario real: el servidor queda en segundo plano,
//! responde por HTTP y se apaga.

use std::path::Path;
use std::process::{Command, Output};

fn brevikey(home: &Path, port: u16, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_brevikey"))
        .args(args)
        .env("BREVIKEY_HOME", home)
        .env_remove("BREVIKEY_VAULT")
        .env("BREVIKEY_PASSWORD", "clave-de-prueba")
        .env("BREVIKEY_PORT", port.to_string())
        .env("BREVIKEY_BACKUP_EVERY", "0")
        .output()
        .unwrap()
}

fn json(out: Output) -> serde_json::Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn server_on_status_off() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    assert!(brevikey(h, port, &["init"]).status.success());

    assert_eq!(
        json(brevikey(h, port, &["--json", "server", "status"]))["running"],
        false
    );
    let on = json(brevikey(h, port, &["--json", "server", "on"]));
    assert_eq!(on["running"], true);
    assert_eq!(on["url"], format!("http://127.0.0.1:{port}/mcp"));

    // Encender de nuevo no lanza otro proceso.
    let again = json(brevikey(h, port, &["--json", "server", "on"]));
    assert_eq!(again["pid"], on["pid"]);

    // Responde por HTTP (lo que usa un agente remoto, sin nada instalado).
    let health = std::net::TcpStream::connect(("127.0.0.1", port));
    assert!(health.is_ok());

    assert_eq!(
        json(brevikey(h, port, &["--json", "server", "off"]))["running"],
        false
    );
    assert_eq!(
        json(brevikey(h, port, &["--json", "server", "status"]))["running"],
        false
    );
    assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
}
