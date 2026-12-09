//! Implementación mínima del protocolo MCP (JSON-RPC 2.0) con herramientas
//! para gestionar los secretos. La comparten el transporte HTTP y el stdio.

use std::sync::{Arc, Mutex};

use brevikey_core::{vault::MAX_VALUE_CHARS, EntryUpdate, NewEntry, Scope, Vault};
use serde_json::{json, Value};

pub const SUPPORTED_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const INSTRUCTIONS: &str = "BreviKey guarda variables privadas cifradas (claves de API, contraseñas, \
tokens, usuarios, IDs; hasta 200 caracteres) con una descripción. Trátalas siempre como secretos. \
No necesitas instalar nada: todo se hace con estas herramientas. Usa list_secrets para descubrir qué hay (no devuelve valores), \
get_secret para leer el valor de uno concreto, y add_secret/update_secret/delete_secret para \
modificarlos si tu token lo permite. No repitas valores secretos en tus respuestas salvo que el \
usuario lo pida.";

#[derive(Clone)]
pub struct McpHandler {
    pub vault: Arc<Mutex<Vault>>,
}

fn rpc_result(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn rpc_error(id: &Value, code: i64, message: impl Into<String>) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message.into()}})
}

fn tool_text(text: String, is_error: bool) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": is_error})
}

fn tools(scope: Scope) -> Vec<Value> {
    let mut t = vec![
        json!({
            "name": "list_secrets",
            "title": "Listar secretos",
            "description": "Lista los secretos guardados (nombre, descripción, fechas) sin revelar sus valores. Acepta un filtro opcional por texto.",
            "inputSchema": {"type": "object", "properties": {
                "query": {"type": "string", "description": "Texto a buscar en nombre o descripción"}
            }},
            "annotations": {"readOnlyHint": true}
        }),
        json!({
            "name": "get_secret",
            "title": "Leer secreto",
            "description": "Devuelve el valor descifrado y la descripción de un secreto por nombre o id.",
            "inputSchema": {"type": "object", "properties": {
                "name": {"type": "string", "description": "Nombre o id del secreto"}
            }, "required": ["name"]},
            "annotations": {"readOnlyHint": true}
        }),
    ];
    if scope.can_write() {
        t.push(json!({
            "name": "add_secret",
            "title": "Agregar secreto",
            "description": "Guarda un texto nuevo cifrado con su descripción. El nombre debe ser único.",
            "inputSchema": {"type": "object", "properties": {
                "name": {"type": "string", "description": "Identificador único, p. ej. OPENAI_API_KEY"},
                "description": {"type": "string", "description": "Qué es este texto y para qué sirve"},
                "value": {"type": "string", "maxLength": MAX_VALUE_CHARS, "description": format!("Texto a cifrar (hasta {MAX_VALUE_CHARS} caracteres)")}
            }, "required": ["name", "value"]}
        }));
        t.push(json!({
            "name": "update_secret",
            "title": "Editar secreto",
            "description": "Modifica el nombre, la descripción y/o el valor de un secreto existente.",
            "inputSchema": {"type": "object", "properties": {
                "name": {"type": "string", "description": "Nombre o id actual"},
                "new_name": {"type": "string"},
                "description": {"type": "string"},
                "value": {"type": "string", "maxLength": MAX_VALUE_CHARS}
            }, "required": ["name"]},
            "annotations": {"idempotentHint": true}
        }));
        t.push(json!({
            "name": "delete_secret",
            "title": "Eliminar secreto",
            "description": "Elimina un secreto de forma permanente.",
            "inputSchema": {"type": "object", "properties": {
                "name": {"type": "string", "description": "Nombre o id"}
            }, "required": ["name"]},
            "annotations": {"destructiveHint": true}
        }));
    }
    t
}

fn arg_str(args: &Value, key: &str) -> Option<String> {
    args.get(key).and_then(|v| v.as_str()).map(str::to_string)
}

impl McpHandler {
    pub fn new(vault: Vault) -> Self {
        Self {
            vault: Arc::new(Mutex::new(vault)),
        }
    }

    /// Procesa un mensaje (o lote). Devuelve `None` si no hay respuesta
    /// (notificaciones).
    pub fn handle(&self, msg: Value, scope: Scope) -> Option<Value> {
        if let Value::Array(items) = msg {
            let out: Vec<Value> = items
                .into_iter()
                .filter_map(|m| self.handle_one(m, scope))
                .collect();
            return if out.is_empty() {
                None
            } else {
                Some(Value::Array(out))
            };
        }
        self.handle_one(msg, scope)
    }

    fn handle_one(&self, msg: Value, scope: Scope) -> Option<Value> {
        let id = msg.get("id").cloned();
        let method = msg
            .get("method")
            .and_then(|m| m.as_str())
            .unwrap_or_default()
            .to_string();
        let Some(id) = id else {
            // Notificación (p. ej. notifications/initialized) o respuesta: sin respuesta.
            return None;
        };
        if method.is_empty() {
            return Some(rpc_error(&id, -32600, "solicitud inválida"));
        }
        let params = msg.get("params").cloned().unwrap_or(Value::Null);
        Some(match method.as_str() {
            "initialize" => {
                let requested = params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let version = if SUPPORTED_VERSIONS.contains(&requested) {
                    requested
                } else {
                    SUPPORTED_VERSIONS[0]
                };
                rpc_result(
                    &id,
                    json!({
                        "protocolVersion": version,
                        "capabilities": {"tools": {"listChanged": false}},
                        "serverInfo": {"name": "brevikey", "title": "BreviKey", "version": env!("CARGO_PKG_VERSION")},
                        "instructions": INSTRUCTIONS
                    }),
                )
            }
            "ping" => rpc_result(&id, json!({})),
            "tools/list" => rpc_result(&id, json!({"tools": tools(scope)})),
            "tools/call" => {
                let name = params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                rpc_result(&id, self.call_tool(name, &args, scope))
            }
            "resources/list" => rpc_result(&id, json!({"resources": []})),
            "prompts/list" => rpc_result(&id, json!({"prompts": []})),
            _ => rpc_error(&id, -32601, format!("método no soportado: {method}")),
        })
    }

    fn call_tool(&self, name: &str, args: &Value, scope: Scope) -> Value {
        let writes = matches!(name, "add_secret" | "update_secret" | "delete_secret");
        if writes && !scope.can_write() {
            return tool_text("este token es de solo lectura".into(), true);
        }
        let mut v = match self.vault.lock() {
            Ok(v) => v,
            Err(p) => p.into_inner(),
        };
        let need = |k: &str| arg_str(args, k).ok_or_else(|| format!("falta el argumento '{k}'"));
        let res: Result<Value, String> = (|| match name {
            "list_secrets" => {
                let list = match arg_str(args, "query") {
                    Some(q) if !q.is_empty() => v.search(&q),
                    _ => v.list(),
                }
                .map_err(|e| e.to_string())?;
                Ok(json!({"count": list.len(), "secrets": list}))
            }
            "get_secret" => {
                let e = v.get(&need("name")?).map_err(|e| e.to_string())?;
                Ok(
                    json!({"id": e.id, "name": e.name, "description": e.description, "value": e.value,
                          "updated_at": e.updated_at}),
                )
            }
            "add_secret" => {
                let e = v
                    .add(NewEntry {
                        name: need("name")?,
                        description: arg_str(args, "description").unwrap_or_default(),
                        value: need("value")?,
                    })
                    .map_err(|e| e.to_string())?;
                Ok(json!({"ok": true, "id": e.id, "name": e.name}))
            }
            "update_secret" => {
                let e = v
                    .update(
                        &need("name")?,
                        EntryUpdate {
                            name: arg_str(args, "new_name"),
                            description: arg_str(args, "description"),
                            value: arg_str(args, "value"),
                        },
                    )
                    .map_err(|e| e.to_string())?;
                Ok(json!({"ok": true, "id": e.id, "name": e.name}))
            }
            "delete_secret" => {
                let e = v.remove(&need("name")?).map_err(|e| e.to_string())?;
                Ok(json!({"ok": true, "deleted": e.name}))
            }
            _ => Err(format!("herramienta desconocida: {name}")),
        })();
        match res {
            Ok(val) => {
                let mut out = tool_text(
                    serde_json::to_string_pretty(&val).unwrap_or_default(),
                    false,
                );
                out["structuredContent"] = val;
                out
            }
            Err(e) => tool_text(e, true),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brevikey_core::crypto::KdfParams;

    pub fn handler() -> (tempfile::TempDir, McpHandler) {
        let dir = tempfile::tempdir().unwrap();
        let v = Vault::init_with_kdf(
            &dir.path().join("v.bkv"),
            "pw",
            KdfParams::new_insecure_for_tests(),
        )
        .unwrap();
        (dir, McpHandler::new(v))
    }

    fn call(h: &McpHandler, scope: Scope, name: &str, args: Value) -> Value {
        h.handle(
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}}),
            scope,
        )
        .unwrap()["result"]
            .clone()
    }

    #[test]
    fn flow() {
        let (_d, h) = handler();
        let init = h
            .handle(json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}), Scope::Read)
            .unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
        assert!(h
            .handle(
                json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
                Scope::Read
            )
            .is_none());

        let ro = h
            .handle(
                json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
                Scope::Read,
            )
            .unwrap();
        assert_eq!(ro["result"]["tools"].as_array().unwrap().len(), 2);

        let r = call(
            &h,
            Scope::Read,
            "add_secret",
            json!({"name":"K","value":"v"}),
        );
        assert_eq!(r["isError"], true);
        let r = call(
            &h,
            Scope::ReadWrite,
            "add_secret",
            json!({"name":"K","value":"v","description":"d"}),
        );
        assert_eq!(r["isError"], false);
        let r = call(&h, Scope::Read, "get_secret", json!({"name":"K"}));
        assert_eq!(r["structuredContent"]["value"], "v");
        let r = call(
            &h,
            Scope::ReadWrite,
            "update_secret",
            json!({"name":"K","value":"w"}),
        );
        assert_eq!(r["isError"], false);
        let r = call(&h, Scope::Read, "list_secrets", json!({"query":"d"}));
        assert_eq!(r["structuredContent"]["count"], 1);
        assert!(r["content"][0]["text"]
            .as_str()
            .unwrap()
            .find("\"w\"")
            .is_none());
        let r = call(&h, Scope::ReadWrite, "delete_secret", json!({"name":"K"}));
        assert_eq!(r["isError"], false);
        let r = call(&h, Scope::Read, "get_secret", json!({"name":"K"}));
        assert_eq!(r["isError"], true);
    }
}
