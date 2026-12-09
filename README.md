# BreviKey

Guarda variables privadas cifradas (claves de API, contraseñas, tokens, usuarios, IDs…) junto
con una descripción de lo que son. Cada valor admite hasta 200 caracteres, sin mínimo, y se
trata siempre como secreto: va cifrado y oculto hasta que lo pides. Pensado para dos tipos de usuario:

- **Agentes de IA**: CLI con salida JSON, servidor **MCP** y una **skill** lista para usar.
- **Humanos**: aplicación de escritorio hecha con **gpui**.

Se instala en **una sola máquina**, que actúa como servidor. Los agentes de otras máquinas se
conectan por MCP con un token, sin instalar nada. Los respaldos van a **Cloudflare R2**
o **AWS S3**.

| Modo claro | Modo oscuro |
|---|---|
| ![Detalle](docs/gui-detalle.png) | ![Modo oscuro](docs/gui-oscuro.png) |

La aplicación sigue el tema del sistema (claro u oscuro). El botón junto a «Bloquear» alterna
entre sistema, claro y oscuro, y recuerda la elección.

![Respaldo](docs/gui-respaldo.png)

## En 3 pasos

En el servidor (la máquina que guarda las variables):

```bash
cargo install --locked brevikey
brevikey init                                   # crea la bóveda
brevikey server on                              # enciende el servidor y te da el comando
```

En cada máquina remota, pega el comando que entregó `server on` (no se instala nada más):

```bash
claude mcp add --transport http brevikey https://….trycloudflare.com/mcp --header "Authorization: Bearer bk_…"
```

Vuelve a ver el comando cuando quieras con `brevikey server command` o, en la app de escritorio,
en el botón **Servidor MCP** de la barra lateral (con «Copiar comando»).

**¿URL fija o temporal?**

- **Sin dominio** (lo de arriba): `server on` abre un Quick Tunnel de Cloudflare, sin cuenta ni
  configuración. La URL (`*.trycloudflare.com`) **cambia cada vez que se enciende el servidor**,
  y hay que volver a pegar el comando en las máquinas remotas. Cloudflare no da garantías de
  disponibilidad para estos túneles y limita cuántos se crean seguidos desde una misma IP.
- **Con dominio en Cloudflare** (recomendado): ejecuta una vez
  `brevikey setup --hostname keys.tu-dominio.com`. Desde entonces la URL es **fija y única** para
  ese servidor, y queda protegida además con Cloudflare Access.

El comando solo cambia si cambia la URL o si revocas el token `servidor`.
Para atenderlo solo en local, sin túnel: `BREVIKEY_NO_TUNNEL=1 brevikey server on`.

## Instalación guiada (recomendada)

Solo necesitas una cuenta de Cloudflare con un dominio. No hace falta tener un token de API:
el asistente te lleva a crearlo.

```bash
brevikey setup
```

1. Crea la bóveda y te pide la contraseña maestra.
2. Abre Cloudflare en tu navegador con un token **ya armado con los permisos justos**.
   Inicias sesión, pulsas *Create Token* y pegas el token.
3. Eliges el dominio y el subdominio (por defecto `keys.tudominio.com`). El asistente crea:
   - un bucket R2 para los respaldos (y sube el primero),
   - un Cloudflare Tunnel apuntando a `localhost:7878`,
   - el registro DNS del subdominio,
   - una aplicación de Cloudflare Access con un Service Token.
4. Descarga `cloudflared` si no lo tienes (verifica su SHA-256 con el que publica GitHub).
5. Opcionalmente crea la conexión de tu primer agente y te da el comando para pegar.

Después enciende el servidor con `brevikey server on` (levanta también el túnel): te muestra la
URL y el comando para las máquinas remotas. Si prefieres un token distinto por máquina (para
revocarlos por separado), usa `brevikey connect <nombre>`.

En la app de escritorio, el mismo asistente está en **Acceso remoto (Cloudflare)**. Se abre solo
al crear la bóveda.

| Asistente | Conexión de un agente |
|---|---|
| ![Asistente](docs/gui-asistente.png) | ![Conexión](docs/gui-conexion.png) |

Para agentes o scripts: `brevikey setup --cf-token … --hostname keys.tudominio.com --agent laptop`.
Usa `--no-access` para omitir Cloudflare Access, o `--local-only` para crear solo la bóveda.

## Contenido del repositorio

```
crates/brevikey-core   bóveda cifrada, tokens y respaldos (biblioteca)
crates/brevikey-cli    binario `brevikey`: CLI + servidor MCP (HTTP y stdio)
crates/brevikey-gui    binario `brevikey-gui`: app de escritorio (gpui / GPUI Kit)
skill/brevikey         skill para agentes (SKILL.md)
```

## Instalación

Lo más rápido es bajar los binarios de Linux, macOS o Windows desde
[Releases](https://github.com/elvisbrevi/BreviKey/releases) (GitHub muestra el SHA-256 de cada
archivo; `gh release download` lo verifica al bajarlo).

Para compilar desde el código se requiere Rust estable reciente (probado con 1.100).

```bash
cargo install --locked brevikey             # desde crates.io: instala `brevikey`
cargo install --locked brevikey-gui         # desde crates.io: la GUI (opcional)
# o desde el código:
cargo install --path crates/brevikey-cli      # instala `brevikey`
cargo install --path crates/brevikey-gui      # instala `brevikey-gui` (opcional)
```

Si antes instalaste desde el código cuando el paquete se llamaba `brevikey-cli`, quítalo primero
con `cargo uninstall brevikey-cli` (o agrega `--force`).

La GUI en Linux necesita las librerías gráficas del sistema:

```bash
sudo apt install libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev libvulkan-dev \
  libx11-xcb-dev libxcb1-dev libfontconfig-dev
```

## Uso rápido (CLI)

```bash
brevikey init                                   # crea la bóveda y pide la contraseña maestra
printf '%s' 'sk-…' | brevikey add OPENAI_API_KEY -d "Clave de OpenAI del proyecto X" --stdin
brevikey list                                   # nombre + descripción (sin valores)
brevikey list openai                            # filtra
brevikey show OPENAI_API_KEY                    # todo, incluido el valor
brevikey get OPENAI_API_KEY                     # solo el valor (para $(...))
brevikey edit OPENAI_API_KEY -d "Nueva descripción"
printf '%s' 'sk-nuevo' | brevikey edit OPENAI_API_KEY --stdin
brevikey copy OPENAI_API_KEY                    # al portapapeles, se limpia a los 30 s
brevikey rm OPENAI_API_KEY
```

- `--json` en cualquier comando da salida estructurada (los errores salen como `{"ok":false,"error":…}`).
- La contraseña maestra se pide en la terminal o se lee de `BREVIKEY_PASSWORD`.
- La bóveda vive en el directorio de datos del usuario (`brevikey where`). Se cambia con
  `BREVIKEY_HOME` o `--vault`.

## Servidor MCP para agentes

### En la misma máquina (stdio)

```bash
claude mcp add brevikey -e BREVIKEY_PASSWORD=… -- brevikey mcp
```

### Desde otras máquinas (HTTP)

**Las máquinas remotas no instalan nada**: ni BreviKey, ni la skill, ni `cloudflared`. Solo
configuran el servidor MCP en su agente; el servidor le explica al agente cómo usar las variables.

En la máquina servidor (la que guarda la bóveda) se usa la GUI o el CLI, y el servidor MCP se
enciende o apaga desde cualquiera de los dos (es el mismo servidor):

```bash
brevikey server on                   # lo enciende en segundo plano y muestra URL y comando
brevikey server command              # vuelve a mostrar el comando (y el JSON para otros clientes)
brevikey server status               # ¿está encendido?
brevikey server off                  # lo apaga
brevikey connect laptop              # opcional: un token propio para una máquina
```

En la GUI es el botón **Servidor MCP encendido / apagado** de la barra lateral. Sigue encendido
aunque cierres o bloquees la app, hasta que lo apagues. `brevikey serve` hace lo mismo en primer
plano (para systemd).

`connect` crea un token (`bk_…`) y muestra el comando listo para la otra máquina:

```bash
claude mcp add --transport http brevikey https://keys.tudominio.com/mcp \
  --header "Authorization: Bearer bk_…"
```

También imprime el JSON `mcpServers` para Cursor, Claude Desktop y otros clientes.

Tokens:

```bash
brevikey token create ci --scope read     # read = listar y leer; read-write = también editar
brevikey token list
brevikey token revoke laptop
```

Herramientas MCP: `list_secrets`, `get_secret`, y con permiso de escritura `add_secret`,
`update_secret` y `delete_secret`.

### Dejarlo corriendo como servicio (systemd)

`serve` necesita la contraseña maestra sin terminal. Guárdala en un archivo que solo lea tu
usuario y crea una unidad de usuario:

```bash
mkdir -p ~/.config/brevikey ~/.config/systemd/user
install -m 600 /dev/null ~/.config/brevikey/env
echo 'BREVIKEY_PASSWORD=tu-contraseña' > ~/.config/brevikey/env

cat > ~/.config/systemd/user/brevikey.service <<'UNIT'
[Unit]
Description=BreviKey (servidor MCP)
After=network-online.target

[Service]
EnvironmentFile=%h/.config/brevikey/env
ExecStart=%h/.cargo/bin/brevikey serve
Restart=on-failure

[Install]
WantedBy=default.target
UNIT

systemctl --user daemon-reload
systemctl --user enable --now brevikey
loginctl enable-linger "$USER"   # que arranque sin iniciar sesión
journalctl --user -u brevikey -f
```

`serve` levanta también el túnel de `brevikey setup` y termina limpio con SIGTERM. Con systemd,
`brevikey server status` y el botón de la GUI también lo ven; para que no vuelva a arrancar en el
siguiente inicio de sesión usa `systemctl --user disable --now brevikey`.

### Exponerlo fuera de tu red a mano: Cloudflare Tunnel

`brevikey setup` hace todo esto por ti. Si prefieres hacerlo a mano:

Solo se instala `cloudflared` en la máquina servidor; los clientes no instalan nada.

```bash
# Prueba rápida (URL temporal *.trycloudflare.com que cambia en cada arranque)
cloudflared tunnel --url http://localhost:7878

# Uso permanente con tu dominio
cloudflared tunnel login
cloudflared tunnel create brevikey
cloudflared tunnel route dns brevikey keys.tudominio.com
cloudflared tunnel run --url http://localhost:7878 brevikey
```

**Capa extra con Cloudflare Access (opcional).** En Zero Trust crea un *Service Token* y una
aplicación de Access para `keys.tudominio.com` con una política *Service Auth* que lo exija.
Los clientes solo envían dos cabeceras más:

```bash
brevikey connect laptop --url https://keys.tudominio.com \
  --cf-access-id <CLIENT_ID>.access --cf-access-secret <CLIENT_SECRET>
```

No uses el login interactivo de Access (correo/Google): obligaría a usar navegador o
`cloudflared` en cada cliente.

> Cloudflare termina el HTTPS en su red, así que los valores que lee un agente pasan
> descifrados por ella. La bóveda en disco y los respaldos siguen cifrados de punta a punta.
> Si prefieres que nada salga de tu red privada, usa Tailscale (requiere instalarlo en cada cliente).

## Skill para agentes (opcional)

No hace falta para usar BreviKey por MCP: el servidor ya le da al agente las instrucciones. Sirve
para agentes que corren en la máquina servidor y usan el CLI. Copia `skill/brevikey` a la carpeta de skills de tu agente, por ejemplo
`~/.claude/skills/brevikey`. Explica cómo descubrir, leer y guardar secretos con el CLI o
el MCP sin exponer valores.

## Respaldos en la nube

```bash
brevikey backup config r2 --account-id <ID> --bucket <BUCKET> --access-key-id <KEY>
# (pide el Secret Access Key de forma oculta)
# o AWS S3:
brevikey backup config s3 --region us-east-1 --bucket <BUCKET> --access-key-id <KEY>
brevikey backup now          # sube vault-<fecha>.bkv y actualiza latest.bkv
brevikey backup list
brevikey backup restore      # restaura el último (deja la bóveda anterior como .prev)
```

En una máquina nueva, sin bóveda:

```bash
brevikey backup restore r2 --account-id … --bucket … --access-key-id … --secret-access-key …
brevikey backup restore s3 --region … --bucket … --access-key-id … --secret-access-key …
```

Con un respaldo configurado, `brevikey serve` sube uno automáticamente cada 60 minutos si la
bóveda cambió (`--backup-every <minutos>`, `0` lo desactiva). Desde la GUI, el botón
"Respaldo en la nube" hace lo mismo que estos comandos.

## Seguridad

- La contraseña maestra pasa por **Argon2id** (64 MiB, 3 iteraciones) y la clave resultante
  cifra una clave de datos aleatoria de 256 bits.
- Toda la bóveda (nombres, descripciones, valores, tokens y credenciales de respaldo) se cifra con
  **XChaCha20-Poly1305** en un solo archivo, con escritura atómica y permisos `0600`.
- De los tokens de agente solo se guarda su hash SHA-256, dentro de la bóveda cifrada. Un token
  inválido espera 500 ms antes de responder, para frenar la fuerza bruta.
- El servidor HTTP rechaza peticiones con cabecera `Origin` (protección contra DNS rebinding
  desde navegadores) salvo que uses `--allow-browser-origins`.
- Los respaldos suben el archivo ya cifrado.
- La CLI, el servidor y la GUI pueden usar la bóveda a la vez: cada operación la relee bajo
  un bloqueo de archivo.

## Desarrollo

```bash
cargo test                       # núcleo + CLI + MCP
cargo build -p brevikey-gui      # GUI (no está en los miembros por defecto)
```
