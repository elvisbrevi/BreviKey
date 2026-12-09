//! `brevikey server on|status|off` con el binario real: el servidor queda en segundo plano,
//! responde por HTTP y se apaga.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Output};

/// Apaga el servidor aunque falle una aserción, para no dejar procesos sueltos.
struct Off<'a>(&'a Path, u16);

impl Drop for Off<'_> {
    fn drop(&mut self) {
        let _ = brevikey(self.0, self.1, &["server", "off"]);
    }
}

fn health(port: u16) -> String {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(b"GET /health HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut r = String::new();
    s.read_to_string(&mut r).unwrap();
    r
}

fn brevikey(home: &Path, port: u16, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_brevikey"))
        .args(args)
        .env("BREVIKEY_HOME", home)
        .env_remove("BREVIKEY_VAULT")
        .env("BREVIKEY_PASSWORD", "clave-de-prueba")
        .env("BREVIKEY_PORT", port.to_string())
        .env("BREVIKEY_NO_TUNNEL", "1")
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
    let _off = Off(h, port);
    let on = json(brevikey(h, port, &["--json", "server", "on"]));
    assert_eq!(on["running"], true);
    assert_eq!(on["url"], format!("http://127.0.0.1:{port}/mcp"));
    // El comando para el remoto es siempre el mismo.
    let cmd = json(brevikey(h, port, &["--json", "server", "command"]));
    assert_eq!(cmd["command"], on["command"]);
    assert!(on["command"]
        .as_str()
        .unwrap()
        .contains("Authorization: Bearer bk_"));

    // Encender de nuevo no lanza otro proceso.
    let again = json(brevikey(h, port, &["--json", "server", "on"]));
    assert_eq!(again["pid"], on["pid"]);

    // Responde por HTTP (lo que usa un agente remoto, sin nada instalado).
    let r = health(port);
    assert!(
        r.starts_with("HTTP/1.0 200") && r.contains("\"brevikey\""),
        "{r}"
    );

    // Otra bóveda no reutiliza el servidor encendido.
    let other = h.join("otra.bkv");
    let other = other.to_str().unwrap();
    assert!(brevikey(h, port, &["--vault", other, "init"])
        .status
        .success());
    let out = brevikey(h, port, &["--vault", other, "server", "on"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("otra bóveda"));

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
