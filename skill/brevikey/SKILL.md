---
name: brevikey
description: Guardar, buscar, leer, editar, copiar o eliminar variables privadas cifradas (claves de API, contraseñas, tokens, usuarios, IDs) en BreviKey mediante su CLI o su servidor MCP. Úsala cuando el usuario mencione BreviKey o necesites un secreto o credencial que podría estar guardado ahí.
---

# BreviKey

BreviKey guarda variables privadas cifradas (hasta 200 caracteres), cada una con un **nombre** único (p. ej. `OPENAI_API_KEY`)
y una **descripción** de lo que es. Hay dos formas de usarlo:

1. **MCP** (preferida si el servidor `brevikey` está conectado): herramientas
   `list_secrets`, `get_secret`, `add_secret`, `update_secret`, `delete_secret`. Es la única
   vía en máquinas remotas, que no tienen BreviKey instalado.
2. **CLI** `brevikey`, solo en la máquina servidor (donde está la bóveda).

## Reglas

- Primero descubre qué hay con `list_secrets` / `brevikey --json list [filtro]`: devuelve
  nombre y descripción **sin** valores. Lee solo el valor que necesites.
- No muestres valores secretos en tus respuestas ni los escribas en archivos, logs o commits
  salvo que el usuario lo pida explícitamente. Úsalos directamente (p. ej. como variable de entorno).
- Al guardar algo nuevo, escribe siempre una descripción clara: qué es, de qué servicio y para qué.
- Pide confirmación antes de eliminar o sobrescribir un valor existente.
- Si una herramienta responde "solo lectura", el token del agente no permite escribir: díselo al usuario.

## MCP

| Herramienta     | Argumentos                                         | Notas                         |
|-----------------|----------------------------------------------------|-------------------------------|
| `list_secrets`  | `query?`                                           | Sin valores                   |
| `get_secret`    | `name` (nombre o id)                               | Devuelve `value`              |
| `add_secret`    | `name`, `value` (≤ 200 caracteres), `description?` | Requiere token de escritura   |
| `update_secret` | `name`, `new_name?`, `description?`, `value?` (≤ 200) | Requiere token de escritura |
| `delete_secret` | `name`                                             | Requiere token de escritura   |

Copiar al portapapeles no existe por MCP (el portapapeles sería el del servidor); usa el valor directamente.

## CLI

La contraseña maestra se lee de `BREVIKEY_PASSWORD` (o se pide en la terminal).
Usa siempre `--json` para obtener salida estructurada; los errores salen como
`{"ok": false, "error": "..."}` con código de salida 1.

```bash
brevikey --json list                      # todos (sin valores)
brevikey --json list stripe               # filtra por nombre/descripción
brevikey get OPENAI_API_KEY               # imprime solo el valor (ideal para $(...))
brevikey --json show OPENAI_API_KEY       # valor + descripción + fechas
printf '%s' "$VALOR" | brevikey add NOMBRE -d "Descripción" --stdin
brevikey edit NOMBRE -d "Nueva descripción"
printf '%s' "$NUEVO" | brevikey edit NOMBRE --stdin
brevikey edit NOMBRE --new-name OTRO_NOMBRE
brevikey rm NOMBRE --yes
brevikey copy NOMBRE --clear-after 30     # portapapeles local
```

Usar un secreto sin exponerlo:

```bash
OPENAI_API_KEY="$(brevikey get OPENAI_API_KEY)" python script.py
```

Pasa los valores por `--stdin` en lugar de `--value` para que no queden en el historial
de la shell ni en la lista de procesos.
