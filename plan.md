# Plan de pendientes de BreviKey

Estado al 8 de diciembre de 2026. En `main` ya están el núcleo cifrado, el CLI con servidor
MCP (HTTP y stdio), la GUI en gpui, la skill, los respaldos en R2 y el asistente
`brevikey setup` (PR #1), y las correcciones del asistente para reejecutar Access y explicar
los errores de permisos (PR #2, ya fusionado). La CI (fmt, clippy, tests y compilación de la
GUI) pasa en `main`.

**Quién lo hace:**
- 🙋 **Elvis**: necesita tus manos, tu cuenta o tus máquinas.
- 🤖 **Claude**: lo puedo hacer yo desde la nube.
- 🤝 **Ambos**: tú das un dato o un permiso y yo hago el resto.

## 1. Configuración pendiente

Ya creado en tu cuenta de Cloudflare: el bucket R2 `brevikey-backups`, el túnel
`brevikey-keys-elvisbrevi-cl` (apunta a `localhost:7878`) y el CNAME con proxy de
`keys.elvisbrevi.cl`.

- [ ] 🙋 **Instalar BreviKey en tu servidor** desde `main`:
      `cargo install --path crates/brevikey-cli`.
- [ ] 🙋 **Terminar el asistente en tu servidor**: `brevikey setup --hostname keys.elvisbrevi.cl`.
      Crea el Service Token y la aplicación/política de Cloudflare Access que faltan, y guarda
      el secreto de Access en la bóveda real (no en una de prueba). El asistente reutiliza el
      bucket, el túnel y el DNS que ya existen.
      - El token de Cloudflare que usa este entorno en la nube (id `005cf5b3…`) no tiene
        *Access: Service Tokens Edit* ni *Access: Apps and Policies Edit*; por eso no se pudo
        terminar desde aquí. El token que pegues en el asistente sí debe tenerlos (la plantilla
        que abre el asistente ya los incluye).
- [ ] 🙋 **Dejar `brevikey serve` corriendo como servicio** (systemd en Linux) para que arranque
      solo y levante el túnel. Hace falta decidir cómo se entrega la contraseña maestra
      (`BREVIKEY_PASSWORD` en un archivo con permisos 0600 o credencial de systemd).
- [ ] 🤖 **Documentar y/o generar la unidad systemd** (`brevikey service install` o un ejemplo en
      el README). Hoy el servidor maneja SIGTERM, pero no hay unidad ni instrucciones.
- [ ] 🙋 (Opcional) Si quieres que los futuros hilos en la nube puedan tocar Access, editar los
      permisos del token `005cf5b3…` en el panel de Cloudflare o reemplazar el secreto de red
      del entorno (el cambio de secreto solo aplica en una sesión nueva).

## 2. Pruebas pendientes

- [ ] 🤝 **Probar las credenciales S3 de R2 derivadas del token** (id del token + SHA-256 del
      token). No se pudieron probar aquí porque el proxy inyecta el token y la variable local es
      un marcador. Prueba: `brevikey backup now` y `brevikey backup list` en tu servidor.
- [ ] 🤝 **Probar la restauración**: `brevikey backup restore` en una máquina sin bóveda, con
      las credenciales de R2, y comprobar que abre con la contraseña maestra.
- [ ] 🙋 **Prueba de punta a punta real**: `brevikey serve` + cloudflared en el servidor, luego
      `brevikey connect laptop` y conectar un agente desde **otra máquina** (por ejemplo Claude
      Code con la URL `https://keys.elvisbrevi.cl/mcp` y las cabeceras de Access). Verificar:
      listar, leer, crear, editar y borrar; que un token `read` no pueda escribir; que un token
      revocado falle; y que sin cabeceras de Access Cloudflare rechace la petición.
- [ ] 🙋 **GUI en escritorios reales**: Linux (X11 y Wayland), macOS y Windows. Revisar
      agregar, editar, borrar, ver, copiar al portapapeles, el panel "Acceso remoto
      (Cloudflare)", el botón de iniciar servidor y el respaldo en la nube. Hasta ahora solo se
      compiló en CI y se vio con capturas en un entorno sin pantalla real.
- [ ] 🤖 **Prueba de integración del servidor MCP por HTTP** (tokens, scopes, rechazo de
      `Origin`, retardo ante token inválido). Hoy solo hay un test en `mcp.rs` y el mock de la
      API de Cloudflare.
- [ ] 🤖 **Tests de respaldo contra un S3 falso** (por ejemplo MinIO o un mock HTTP) para
      `backup now/list/restore` sin depender de R2.
- [ ] 🙋 **Probar la skill** copiando `skill/brevikey` a `~/.claude/skills/` en una máquina
      cliente y pidiéndole a un agente que lea y guarde un secreto.

## 3. Desarrollo pendiente

- [ ] 🤝 **Login con OAuth de Cloudflare** (PKCE) en lugar de pegar un token. Requiere que
      registres un cliente OAuth en Cloudflare y me pases el client id; el resto lo programo yo.
- [ ] 🤖 **AWS S3 como destino de respaldo**. Hoy `brevikey backup config s3` y la GUI lo
      muestran como "próximamente" (`model.rs`). Es en gran parte reutilizar el cliente S3 de R2
      con otra URL y región.
- [ ] 🤖 **Verificar el checksum de `cloudflared` descargado**. `cloudflared::ensure()` lo baja
      de GitHub Releases sin comprobar SHA-256 ni firma.
- [ ] 🤖 **Respaldos automáticos** (por ejemplo tras cada cambio o con un intervalo en
      `serve`). Hoy el respaldo es manual.
- [ ] 🤖 **Binarios publicados**: workflow de release que compile `brevikey` y `brevikey-gui`
      para Linux, macOS y Windows, para no depender de `cargo install`.
- [ ] 🤖 **Cambiar la contraseña maestra desde la GUI**. El núcleo ya tiene
      `Vault::change_password` y el CLI lo usa, pero la GUI no lo expone.

## 4. Revisión de código

Búsqueda de `TODO`, `FIXME`, `todo!` y `unimplemented!` en el repo: **no hay ninguno**. Los
únicos marcadores de trabajo pendiente son los de AWS S3 "próximamente" (README y
`crates/brevikey-core/src/model.rs`). Los demás huecos detectados están en las secciones de
arriba (checksum de cloudflared, unidad de servicio, respaldos automáticos, cobertura de tests).

## Orden sugerido

1. Instalar en tu servidor y correr `brevikey setup --hostname keys.elvisbrevi.cl`.
2. Probar respaldo y restauración en R2.
3. Prueba de punta a punta desde otra máquina.
4. Servicio systemd para dejarlo permanente.
5. GUI en escritorios reales.
6. Desarrollo: checksum de cloudflared, tests de integración, AWS S3, OAuth, releases.
