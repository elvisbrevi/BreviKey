#!/bin/bash
# Graba la GUI real de BreviKey con una bóveda de demostración (datos falsos).
set -eu
# Binarios de `cargo build -p brevikey -p brevikey-gui`.
T=${T:-$(cargo metadata --no-deps --format-version 1 | jq -r .target_directory)/debug}
trap '$T/brevikey server off >/dev/null 2>&1 || true; kill $(jobs -p) 2>/dev/null || true' EXIT
OUT=.
export BREVIKEY_HOME=$(mktemp -d) BREVIKEY_PORT=7911 BREVIKEY_BACKUP_EVERY=0 BREVIKEY_PASSWORD=demo-brevikey
$T/brevikey init >/dev/null
add(){ $T/brevikey add "$1" -d "$2" -v "$3" >/dev/null; }
add OPENAI_API_KEY "Clave de OpenAI del proyecto Atlas" "sk-proj-demo-4f9c2a7e1b8d"
add GITHUB_TOKEN "Token personal para los agentes de CI" "ghp_demo7Hq2Lw9Xz4Rt1Pk"
add STRIPE_SECRET_KEY "Pagos en producción" "sk_live_demo51Hx8Qw"
add SUPABASE_URL "Base de datos del panel de clientes" "https://demo-atlas.supabase.co"
add AWS_ACCESS_KEY_ID "Respaldos S3 de la empresa" "AKIADEMO7QX2"
unset BREVIKEY_PASSWORD
echo claro > $BREVIKEY_HOME/tema-gui
Xvfb :99 -screen 0 1920x1080x24 >/dev/null 2>&1 & XV=$!
sleep 1; export DISPLAY=:99
$T/brevikey-gui >/dev/null 2>&1 & G=$!
sleep 6
W=$(xdotool search --name BreviKey | head -1)
eval $(xdotool getwindowgeometry --shell "$W")
echo "geom $X $Y $WIDTH $HEIGHT"
ffmpeg -loglevel error -y -f x11grab -framerate 30 -video_size ${WIDTH}x${HEIGHT} -i :99.0+$X,$Y -c:v libx264 -preset ultrafast -crf 16 -pix_fmt yuv420p $OUT/gui.mp4 & FF=$!
T0=$(date +%s.%N)
mark(){ echo "$(echo "$(date +%s.%N) - $T0" | bc) $1" >> $OUT/marks.txt; }
: > $OUT/marks.txt
mv_(){ xdotool mousemove --sync $((X+$1)) $((Y+$2)); }
click(){ mv_ $1 $2; sleep 0.25; xdotool click 1; }
sleep 1.5; mark bloqueo
mv_ 490 340; sleep 0.3
xdotool type --delay 70 demo-brevikey; sleep 0.4
click 490 384; mark desbloquea; sleep 3.5
mv_ 120 229; sleep 0.5; xdotool click 1; mark detalle; sleep 1.8
click 362 245; mark mostrar; sleep 1.8
click 440 245; mark copiar; sleep 1.5
click 150 531; mark nueva; sleep 0.8
xdotool type --delay 60 DB_USER; xdotool key Tab
xdotool type --delay 45 "Usuario de la base de datos"; xdotool key Tab
xdotool type --delay 60 "admin_atlas"; sleep 0.6
click 362 308; mark guardar; sleep 2
click 190 26; mark oscuro; sleep 2.5
click 150 491; mark panel_servidor; sleep 1.5
click 428 141; mark enciende; 
for i in $(seq 1 60); do $T/brevikey --json server status 2>/dev/null | grep -q '"running": true' && break; sleep 0.5; done
$T/brevikey --json server status | grep -q '"running": true' || { echo "el servidor no encendió" >&2; exit 1; }
sleep 3; mark encendido
click 390 360; mark copia_comando; sleep 2.5
mark fin
kill -INT $FF; wait $FF
BREVIKEY_PASSWORD=demo-brevikey $T/brevikey --json server command | jq -r .url > $OUT/url.txt
$T/brevikey server off >/dev/null
kill $G $XV
