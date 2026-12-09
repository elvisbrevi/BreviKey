<h1 align="center">BreviKey</h1>

<p align="center"><b>Tus secretos, para tus agentes de IA.</b><br>
Una bóveda cifrada en tu servidor. Tus agentes la usan desde cualquier máquina con un solo comando.</p>

<p align="center">
  <a href="https://brevikey.elvisbrevi.cl">Sitio</a> ·
  <a href="https://crates.io/crates/brevikey">crates.io</a> ·
  <a href="https://github.com/elvisbrevi/BreviKey/releases">Descargas</a> ·
  <a href="https://github.com/elvisbrevi/BreviKey/blob/main/docs/GUIA.md">Guía completa</a>
</p>

<p align="center">
  <a href="https://brevikey.elvisbrevi.cl"><img src="https://raw.githubusercontent.com/elvisbrevi/BreviKey/main/docs/trailer.gif" alt="Trailer de BreviKey" width="720"></a>
</p>

## Empieza en 30 segundos

En el servidor:

```bash
cargo install --locked brevikey
brevikey init          # crea la bóveda cifrada
brevikey server on     # enciende el servidor y te da el comando
```

En cada máquina remota, pega el comando que te dio `server on`. Nada más que instalar:

```bash
claude mcp add --transport http brevikey https://…/mcp --header "Authorization: Bearer bk_…"
```

Desde ese momento tus agentes piden lo que necesitan (`list_secrets`, `get_secret`…) y
tú nunca vuelves a pegar una clave en un chat.

## Por qué BreviKey

- **Cero instalación en los remotos.** Solo se agrega el MCP; funciona con Claude Code, Cursor,
  Claude Desktop o cualquier cliente MCP por HTTP.
- **Cifrado de verdad.** Argon2id + XChaCha20-Poly1305 en un solo archivo. Los respaldos suben ya
  cifrados.
- **Cualquier dato privado.** Claves de API, tokens, usuarios, IDs… hasta 200 caracteres, cada uno
  con una descripción para que el agente elija bien.
- **URL fija con tu dominio**, o temporal sin configurar nada (Cloudflare Quick Tunnel).
- **CLI y app de escritorio**: enciende o apaga el servidor y copia el comando desde ambas. Modo
  claro y oscuro.
- **Respaldos** automáticos en Cloudflare R2 o AWS S3.

## URL fija

Sin dominio, la URL cambia cada vez que enciendes el servidor. Con un dominio en Cloudflare es
fija y queda protegida además con Cloudflare Access:

```bash
brevikey setup --hostname keys.tu-dominio.com   # una sola vez
brevikey server command                         # el comando, cuando lo necesites
```

## App de escritorio

```bash
cargo install --locked brevikey-gui
```

En Linux necesita antes `sudo apt install libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev
libvulkan-dev libx11-xcb-dev libxcb1-dev libfontconfig-dev` (o equivalentes).

O descarga los binarios de Linux, macOS y Windows desde
[Releases](https://github.com/elvisbrevi/BreviKey/releases).

---

Todo lo demás (respaldos, systemd, tokens por máquina, seguridad, desarrollo) está en la
[guía completa](https://github.com/elvisbrevi/BreviKey/blob/main/docs/GUIA.md).
Licencia [MIT](https://github.com/elvisbrevi/BreviKey/blob/main/LICENSE).
