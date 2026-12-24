#!/usr/bin/env bash
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CLI="$ROOT/hidepic.sh"
TMP=$(mktemp -d /tmp/opencode/hidepic-tests.XXXXXX)
trap 'rm -rf "$TMP"' EXIT
PASS=0
FAIL=0

ok() {
  PASS=$((PASS + 1))
  printf 'ok   %s\n' "$1"
}

ko() {
  FAIL=$((FAIL + 1))
  printf 'FAIL %s\n' "$1"
}

check() {
  if [ "$2" = "$3" ]; then ok "$1"; else ko "$1 ($2 != $3)"; fi
}

expect_code() {
  local expected=$1 label=$2
  shift 2
  local out err code
  err=$(mktemp /tmp/opencode/hidepic-err.XXXXXX)
  out=$(mktemp /tmp/opencode/hidepic-out.XXXXXX)
  "$@" >"$out" 2>"$err"
  code=$?
  if [ "$code" -eq "$expected" ]; then
    ok "$label [exit $code]"
  else
    ko "$label esperado $expected, obtenido $code: $(head -1 "$err")"
  fi
  printf '%s' "$label" >"$TMP/last-out"
  cp "$out" "$TMP/last.stdout"
  cp "$err" "$TMP/last.stderr"
  rm -f "$out" "$err"
  return 0
}

make_carriers() {
  python3 - "$TMP" <<'PY'
import sys, os, struct, zlib, base64
root = sys.argv[1]
w = h = 8
raw = b''.join(b'\x00' + b''.join(bytes(((x * 30) % 256, (y * 30) % 256, 120)) for x in range(w)) for y in range(h))
def chunk(t, d):
    return struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d) & 0xffffffff)
png = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b'')
open(os.path.join(root, 'carrier.png'), 'wb').write(png)
jpg = base64.b64decode('/9j/4AAQSkZJRgABAQAAAAAAAAD/2wBDAAMCAgICAgMCAgIDAwMDBAYEBAQEBAgGBgUGCQgKCgkICQkKDA8MCgsOCwkJDRENDg8QEBEQCgwSExIQEw8QEBD/2wBDAQMDAwQDBAgEBAgQCwkLEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBD/wAARCAAQABADAREAAhEBAxEB/8QAFgABAQEAAAAAAAAAAAAAAAAAAAcI/8QAFxAAAwEAAAAAAAAAAAAAAAAAAAEVUv/EABYBAQEBAAAAAAAAAAAAAAAAAAAIBP/EABcRAAMBAAAAAAAAAAAAAAAAAAAWYhf/2gAMAwEAAhEDEQA/AMsXVszZ1BfD5QurYzqA+UTy6tl551BFj5QurYzqA+Uf/9k=')
open(os.path.join(root, 'carrier.jpg'), 'wb').write(jpg)
row = b'\x00\x00\x00' * w
bmp = b'BM' + struct.pack('<IHHI', 54 + len(row) * h, 0, 0, 54) + struct.pack('<IiiHHIIiiII', 40, w, h, 1, 24, 0, len(row) * h, 2835, 2835, 0, 0) + row * h
open(os.path.join(root, 'carrier.bmp'), 'wb').write(bmp)
PY
}

sha() {
  sha256sum "$1" | awk '{print $1}'
}

make_carriers
mkdir -p "$TMP/payload/sub"
printf 'secreto de prueba\n' > "$TMP/payload/nota.txt"
printf 'segundo archivo\n' > "$TMP/payload/sub/otro.txt"
printf 'config temporal\n' > "$TMP/conf"

check 'sintaxis bash' "$(bash -n "$CLI" 2>&1)" ''

"$CLI" --config "$TMP/conf" hide --image "$TMP/carrier.png" --src "$TMP/payload" --out "$TMP/secure.png" --pass 'clave' --mode secure >/dev/null
inspect=$("$CLI" --config "$TMP/conf" inspect --image "$TMP/secure.png")
case "$inspect" in *'SEGURO (AES-256 + HMAC)'*) ok 'inspect detecta modo seguro' ;; *) ko 'inspect detecta modo seguro' ;; esac
mkdir -p "$TMP/out-secure"
"$CLI" --config "$TMP/conf" extract --image "$TMP/secure.png" --out "$TMP/out-secure" --pass 'clave' >/dev/null
check 'round-trip seguro archivo' "$(sha "$TMP/payload/nota.txt")" "$(sha "$TMP/out-secure/nota.txt")"
check 'round-trip seguro subcarpeta' "$(sha "$TMP/payload/sub/otro.txt")" "$(sha "$TMP/out-secure/sub/otro.txt")"

mkdir -p "$TMP/out-wrong"
expect_code 3 'contraseña errónea' "$CLI" --config "$TMP/conf" extract --image "$TMP/secure.png" --out "$TMP/out-wrong" --pass 'mala'
case "$(cat "$TMP/last.stderr")" in *'Contraseña incorrecta o archivo alterado'*) ok 'error HMAC claro' ;; *) ko 'error HMAC claro' ;; esac
check 'sin salida con contraseña errónea' "$(find "$TMP/out-wrong" -type f | wc -l)" '0'

python3 - "$TMP/secure.png" <<'PY'
import sys
p = sys.argv[1]
data = bytearray(open(p, 'rb').read())
data[-30] ^= 1
open(p, 'wb').write(data)
PY
mkdir -p "$TMP/out-tamper"
expect_code 3 'ciphertext alterado' "$CLI" --config "$TMP/conf" extract --image "$TMP/secure.png" --out "$TMP/out-tamper" --pass 'clave'

"$CLI" --config "$TMP/conf" hide --image "$TMP/carrier.jpg" --src "$TMP/payload/nota.txt" --out "$TMP/video.jpg" --pass '' --mode video >/dev/null
check 'cabecera JPG intacta' "$(head -c 3 "$TMP/video.jpg" | od -An -tx1 | tr -d ' \n')" 'ffd8ff'
mkdir -p "$TMP/out-video"
"$CLI" --config "$TMP/conf" extract --image "$TMP/video.jpg" --out "$TMP/out-video" --pass '' >/dev/null
check 'round-trip vídeo sin contraseña' "$(sha "$TMP/payload/nota.txt")" "$(sha "$TMP/out-video/nota.txt")"

"$CLI" --config "$TMP/conf" hide --image "$TMP/carrier.bmp" --src "$TMP/payload/nota.txt" --out "$TMP/plano.bmp" --pass '' --mode secure >/dev/null
mkdir -p "$TMP/out-plano"
"$CLI" --config "$TMP/conf" extract --image "$TMP/plano.bmp" --out "$TMP/out-plano" --pass '' >/dev/null
check 'round-trip seguro sin contraseña' "$(sha "$TMP/payload/nota.txt")" "$(sha "$TMP/out-plano/nota.txt")"

"$CLI" --config "$TMP/conf" hide --image "$TMP/carrier.png" --src "$TMP/payload/nota.txt" --out "$TMP/zipaes.png" --pass 'clave' --mode video >/dev/null
mkdir -p "$TMP/out-aes"
"$CLI" --config "$TMP/conf" extract --image "$TMP/zipaes.png" --out "$TMP/out-aes" --pass 'clave' >/dev/null
check 'round-trip vídeo con ZIP AES' "$(sha "$TMP/payload/nota.txt")" "$(sha "$TMP/out-aes/nota.txt")"
mkdir -p "$TMP/out-aes-wrong"
expect_code 3 'ZIP AES con contraseña errónea' "$CLI" --config "$TMP/conf" extract --image "$TMP/zipaes.png" --out "$TMP/out-aes-wrong" --pass 'mala'

expect_code 2 'imagen ya oculta' "$CLI" --config "$TMP/conf" hide --image "$TMP/video.jpg" --src "$TMP/payload/nota.txt" --out "$TMP/no.png" --pass '' --mode video
printf 'no soy imagen\n' > "$TMP/falso.png"
expect_code 2 'portadora inválida' "$CLI" --config "$TMP/conf" hide --image "$TMP/falso.png" --src "$TMP/payload/nota.txt" --out "$TMP/no2.png" --pass ''
expect_code 2 'imagen inexistente' "$CLI" --config "$TMP/conf" inspect --image "$TMP/ausente.png"
expect_code 1 'opción desconocida' "$CLI" --config "$TMP/conf" --inventado
check 'error de uso va a stderr' "$(wc -c < "$TMP/last.stdout")" '0'
expect_code 5 'sin datos ocultos' "$CLI" --config "$TMP/conf" inspect --image "$TMP/carrier.png"
expect_code 1 'iteraciones inválidas' env HIDEPIC_ITER=abc "$CLI" --config "$TMP/conf" inspect --image "$TMP/carrier.png"

"$CLI" help > "$TMP/help.stdout" 2> "$TMP/help.stderr"
check 'help sale 0 sin TTY' "$?" '0'
case "$(cat "$TMP/help.stdout")" in *'Uso:'*) ok 'help muestra uso en stdout' ;; *) ko 'help muestra uso en stdout' ;; esac
check 'help no escribe errores' "$(wc -c < "$TMP/help.stderr")" '0'
if command -v script >/dev/null 2>&1; then
  script -qec "$CLI help" /dev/null > "$TMP/help.tty" 2>&1
  check 'help sale 0 en TTY' "$?" '0'
  case "$(cat "$TMP/help.tty")" in *'Uso:'*) ok 'help muestra uso en TTY' ;; *) ko 'help muestra uso en TTY' ;; esac
fi

sha_antes=$(sha "$TMP/carrier.png")
expect_code 2 'salida igual a la imagen' "$CLI" --config "$TMP/conf" hide --image "$TMP/carrier.png" --src "$TMP/payload/nota.txt" --out "$TMP/carrier.png" --pass '' --mode video
expect_code 2 'salida igual al original' "$CLI" --config "$TMP/conf" hide --image "$TMP/carrier.png" --src "$TMP/payload/nota.txt" --out "$TMP/payload/nota.txt" --pass '' --mode video
check 'imagen intacta tras validación' "$(sha "$TMP/carrier.png")" "$sha_antes"

"$CLI" --config "$TMP/conf" --dry-run hide --image "$TMP/carrier.png" --src "$TMP/payload/nota.txt" --out "$TMP/dry.png" --pass '' --mode video > "$TMP/dry.stdout"
check 'dry-run sin escribir' "$([ -e "$TMP/dry.png" ] && echo sí || echo no)" 'no'
case "$(cat "$TMP/dry.stdout")" in *'hide:'*) ok 'dry-run informa acción' ;; *) ko 'dry-run informa acción' ;; esac

printf 'ITER=1000\nMODE=secure\n' > "$TMP/conf-precedence"
"$CLI" --config "$TMP/conf-precedence" hide --image "$TMP/carrier.png" --src "$TMP/payload/nota.txt" --out "$TMP/env.png" --pass 'clave' --mode secure >/dev/null
mkdir -p "$TMP/out-env-ok" "$TMP/out-env-bad"
"$CLI" --config "$TMP/conf-precedence" extract --image "$TMP/env.png" --out "$TMP/out-env-ok" --pass 'clave' >/dev/null
check 'config ITER aplicado' "$(sha "$TMP/payload/nota.txt")" "$(sha "$TMP/out-env-ok/nota.txt")"
expect_code 3 'variable HIDEPIC_ITER prevalece' env HIDEPIC_ITER=1001 "$CLI" --config "$TMP/conf-precedence" extract --image "$TMP/env.png" --out "$TMP/out-env-bad" --pass 'clave'

printf '\n%d pruebas correctas, %d fallidas\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
