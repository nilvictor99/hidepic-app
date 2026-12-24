#!/usr/bin/env bash
set -u

PROG=${0##*/}
E_USAGE=1
E_VALIDATION=2
E_CRYPTO=3
E_IO=4
E_NOTFOUND=5

die() {
  local code=$1
  shift
  printf '%s: %s\n' "$PROG" "$*" >&2
  exit "$code"
}

usage() {
  cat <<'EOF'
Uso: hidepic.sh [opciones globales] <mandato> [opciones]

Mandatos:
  hide      Oculta un archivo o carpeta dentro de una imagen
  extract   Extrae los datos ocultos
  inspect   Muestra el modo, tamaño y contenido del contenedor
  help      Muestra esta ayuda

Opciones globales:
  --config RUTA     Configuración (por defecto ~/.config/hidepic/hidepic.conf)
  --quiet           Solo errores
  --dry-run         Muestra la acción sin escribir nada

Opciones de hide:
  --image RUTA      Imagen PNG/JPG/BMP portadora
  --src RUTA        Archivo o carpeta a ocultar
  --out RUTA        Imagen resultante
  --pass TEXTO      Contraseña
  --mode video|secure   VIDEO = ZIP visible en 7-Zip; SEGURO = AES-256 + HMAC

Opciones de extract:
  --image RUTA      Imagen con datos ocultos
  --out RUTA        Carpeta de destino
  --pass TEXTO      Contraseña

Opciones de inspect:
  --image RUTA      Imagen a inspeccionar

Precedencia: opciones > variables HIDEPIC_* > archivo de configuración > valores por defecto.
Códigos de salida: 1 uso, 2 validación, 3 cifrado/contraseña, 4 E/S o dependencia, 5 sin datos ocultos.
EOF
}

log() {
  [ "${QUIET:-0}" -eq 1 ] || printf '%s\n' "$*"
}

config_get() {
  local key=$1 default=$2 file=$3 value=''
  if [ -f "$file" ]; then
    value=$(awk -F= -v k="$key" '
      /^[[:space:]]*#/ { next }
      /^[[:space:]]*$/ { next }
      {
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", $1)
        if ($1 == k) {
          sub(/^[^=]*=/, "", $0)
          gsub(/^[[:space:]]+|[[:space:]]+$/, "", $0)
          print $0
          exit
        }
      }
    ' "$file")
  fi
  printf '%s' "${value:-$default}"
}

init_config() {
  local dir
  dir=$(dirname "$CONFIG")
  if [ ! -f "$CONFIG" ]; then
    mkdir -p "$dir" || die "$E_IO" "No se puede crear $dir"
    cat > "$CONFIG" <<EOF
ITER=210000
MODE=secure
EOF
  fi
}

need_value() {
  [ "$#" -ge 2 ] || die "$E_USAGE" "$1 requiere un valor"
}

prompt() {
  printf '%s: ' "$1" >&2
  IFS= read -r REPLY || REPLY=''
  printf '%s' "$REPLY"
}

prompt_pass() {
  if [ -t 0 ]; then
    printf 'Contraseña (vacía = sin cifrar): ' >&2
    IFS= read -rs REPLY || REPLY=''
    printf '\n' >&2
    printf '%s' "$REPLY"
  else
    prompt 'Contraseña (vacía = sin cifrar)'
  fi
}

gui() {
  [ -n "${DISPLAY:-}" ] && command -v zenity >/dev/null 2>&1
}

pick_file() {
  local title=$1 filter=${2:-}
  if gui; then
    local args=(--file-selection --title="$title")
    [ -n "$filter" ] && args+=(--file-filter="$filter")
    zenity "${args[@]}" 2>/dev/null || true
  else
    prompt "$title (ruta)"
  fi
}

pick_src() {
  if gui; then
    local kind
    kind=$(zenity --list --title='HidePic' --text='¿Qué vas a ocultar?' \
      --column='Tipo' 'Archivo' 'Carpeta' 2>/dev/null) || return 0
    case "$kind" in
      Archivo) zenity --file-selection --title='Archivo a ocultar' 2>/dev/null || true ;;
      Carpeta) zenity --file-selection --directory --title='Carpeta a ocultar' 2>/dev/null || true ;;
    esac
  else
    prompt 'Archivo o carpeta a ocultar (ruta)'
  fi
}

pick_dir() {
  local title=$1
  if gui; then
    zenity --file-selection --directory --title="$title" 2>/dev/null || true
  else
    prompt "$title (carpeta)"
  fi
}

py_core() {
  python3 - "$@" <<'PYCORE'
import sys, os, io, struct, hashlib, hmac, shutil, subprocess, tempfile, zipfile

MAGIC = b'GHID'
VERSION = 1
PLAIN = 0
AES = 1
PLAIN_FOOTER = 14
SECURE_FOOTER = 78

def fail(code, msg):
    sys.stderr.write('hidepic: ' + str(msg) + '\n')
    raise SystemExit(code)

def read_file(path):
    try:
        with open(path, 'rb') as fh:
            return fh.read()
    except OSError as exc:
        fail(4, 'No se puede leer %s: %s' % (path, exc.strerror))

def write_file(path, data):
    try:
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        with open(path, 'wb') as fh:
            fh.write(data)
    except OSError as exc:
        fail(4, 'No se puede escribir %s: %s' % (path, exc.strerror))

def check_carrier(data, path):
    if data.startswith(b'\x89PNG\r\n\x1a\n') or data.startswith(b'\xff\xd8\xff') or data.startswith(b'BM'):
        return
    fail(2, 'Portadora no válida; se espera PNG, JPG o BMP: %s' % path)

def carve(data):
    pos = data.rfind(b'PK\x05\x06')
    if pos < 0:
        return None
    if len(data) < pos + 22:
        return None
    comment = struct.unpack('<H', data[pos + 20:pos + 22])[0]
    if pos + 22 + comment != len(data):
        return None
    size_cd, off_cd = struct.unpack('<II', data[pos + 12:pos + 20])
    start = pos - size_cd - off_cd
    if start < 0 or start >= pos or data[start:start + 2] != b'PK':
        return None
    return data[start:]

def detect(data):
    n = len(data)
    if n >= SECURE_FOOTER and data[n - 78:n - 74] == MAGIC and data[n - 74] == VERSION and data[n - 73] in (PLAIN, AES):
        size = struct.unpack('<Q', data[n - 8:n])[0]
        if 0 < size <= n - SECURE_FOOTER:
            return 'secure', size
    if n >= PLAIN_FOOTER and data[n - 14:n - 10] == MAGIC and data[n - 10] == VERSION and data[n - 9] == PLAIN:
        size = struct.unpack('<Q', data[n - 8:n])[0]
        if 0 < size <= n - PLAIN_FOOTER:
            return 'plain', size
    if carve(data) is not None:
        return 'video', None
    return 'none', None

def derive(password, salt, iterations):
    iterations = int(iterations)
    key = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations, 64)
    return key[:32], key[32:]

def openssl_enc(args, data):
    try:
        proc = subprocess.run(['openssl', 'enc'] + args, input=data,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as exc:
        fail(4, 'openssl no disponible: %s' % exc)
    if proc.returncode:
        fail(3, proc.stderr.decode('utf-8', 'replace').strip() or 'openssl falló')
    return proc.stdout

def make_zip(src, out):
    try:
        with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
            if os.path.isdir(src):
                root = os.path.normpath(src)
                for folder, _dirs, files in os.walk(src):
                    for name in files:
                        path = os.path.join(folder, name)
                        zf.write(path, os.path.relpath(path, root))
            else:
                zf.write(src, os.path.basename(src))
    except OSError as exc:
        fail(4, 'No se puede crear el ZIP: %s' % exc)

def zip_with_password(src, out, password):
    if not shutil.which('7z'):
        fail(4, '7z es necesario para ZIP con contraseña; usa --mode secure')
    cmd = ['7z', 'a', '-tzip', '-p' + password, '-mem=AES256', out, src]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    except OSError as exc:
        fail(4, 'No se puede ejecutar 7z: %s' % exc)
    if proc.returncode:
        fail(3, proc.stderr.decode('utf-8', 'replace').strip() or '7z falló al cifrar el ZIP')
    if not os.path.exists(out):
        fail(4, '7z no creó el ZIP')

def secure_hide(payload, password, iterations):
    salt = os.urandom(16)
    iv = os.urandom(16)
    enc_key, mac_key = derive(password, salt, iterations)
    cipher = openssl_enc(['-aes-256-cbc', '-K', enc_key.hex(), '-iv', iv.hex()], payload)
    tag = hmac.new(mac_key, salt + iv + cipher, hashlib.sha256).digest()
    footer = MAGIC + bytes([VERSION, AES]) + salt + iv + tag + struct.pack('<Q', len(cipher))
    return cipher + footer

def plain_hide(payload):
    footer = MAGIC + bytes([VERSION, PLAIN]) + struct.pack('<Q', len(payload))
    return payload + footer

def recover(data, password, iterations):
    mode, size = detect(data)
    n = len(data)
    if mode == 'secure':
        if not password:
            fail(3, 'Este archivo requiere contraseña')
        cipher = data[n - SECURE_FOOTER - size:n - SECURE_FOOTER]
        salt = data[n - 72:n - 56]
        iv = data[n - 56:n - 40]
        tag = data[n - 40:n - 8]
        enc_key, mac_key = derive(password, salt, iterations)
        expected = hmac.new(mac_key, salt + iv + cipher, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, tag):
            fail(3, 'Contraseña incorrecta o archivo alterado')
        return openssl_enc(['-d', '-aes-256-cbc', '-K', enc_key.hex(), '-iv', iv.hex()], cipher), True
    if mode == 'plain':
        return data[n - PLAIN_FOOTER - size:n - PLAIN_FOOTER], False
    if mode == 'video':
        return carve(data), False
    fail(5, 'No hay datos ocultos en este archivo')

def zip_is_encrypted(payload):
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            return any(info.flag_bits & 1 for info in zf.infolist())
    except zipfile.BadZipFile:
        return payload[:4] == b'PK\x03\x04' and bool(struct.unpack('<H', payload[6:8])[0] & 1)

def safe_names(payload):
    with zipfile.ZipFile(io.BytesIO(payload)) as zf:
        names = zf.namelist()
    for name in names:
        clean = os.path.normpath(name).replace('\\', '/')
        if clean.startswith('/') or clean.startswith('../') or ':' in clean.split('/')[0]:
            fail(2, 'Entrada ZIP insegura: %s' % name)
    return names

def extract_zip(payload, destination, password):
    os.makedirs(destination, exist_ok=True)
    encrypted = zip_is_encrypted(payload)
    if encrypted:
        if not password:
            fail(3, 'El ZIP está cifrado; falta la contraseña')
        if not shutil.which('7z'):
            fail(4, '7z es necesario para extraer ZIP cifrado')
        with tempfile.TemporaryDirectory() as tmp:
            archive = os.path.join(tmp, 'payload.zip')
            write_file(archive, payload)
            cmd = ['7z', 'x', '-p' + password, '-o' + destination, '-y', archive]
            try:
                proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            except OSError as exc:
                fail(4, 'No se puede ejecutar 7z: %s' % exc)
            if proc.returncode:
                fail(3, 'Contraseña incorrecta o ZIP dañado')
        return
    safe_names(payload)
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            zf.extractall(destination)
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        fail(4, 'No se puede extraer el ZIP: %s' % exc)

def cmd_hide(args):
    image_path, src, out, password, mode, iterations = args
    image = read_file(image_path)
    check_carrier(image, image_path)
    if detect(image)[0] != 'none':
        fail(2, 'La imagen ya contiene datos ocultos: %s' % image_path)
    if not os.path.exists(src):
        fail(2, 'No existe el archivo o carpeta: %s' % src)
    if os.path.abspath(out) == os.path.abspath(image_path):
        fail(2, 'La salida no puede ser la misma imagen: %s' % out)
    if os.path.abspath(out) == os.path.abspath(src):
        fail(2, 'La salida no puede ser el archivo o carpeta original: %s' % out)
    if mode not in ('video', 'secure'):
        fail(1, 'Modo desconocido: %s' % mode)
    with tempfile.TemporaryDirectory() as tmp:
        archive = os.path.join(tmp, 'payload.zip')
        if mode == 'video' and password:
            zip_with_password(src, archive, password)
        else:
            make_zip(src, archive)
        payload = read_file(archive)
    if mode == 'secure':
        concealed = secure_hide(payload, password, iterations) if password else plain_hide(payload)
    else:
        concealed = payload
    write_file(out, image + concealed)
    print('Creado: %s (%s, %d bytes ocultos)' % (out, mode, len(concealed)))

def cmd_extract(args):
    image_path, destination, password, iterations = args
    image = read_file(image_path)
    payload, _encrypted = recover(image, password, iterations)
    extract_zip(payload, destination, password)
    print('Extraído en: %s' % destination)

def cmd_inspect(args):
    image_path, password, iterations = args
    image = read_file(image_path)
    mode, size = detect(image)
    if mode == 'none':
        fail(5, 'No hay datos ocultos en este archivo')
    label = {'video': 'VIDEO (ZIP visible)', 'plain': 'SEGURO (sin contraseña)', 'secure': 'SEGURO (AES-256 + HMAC)'}[mode]
    print('Formato: %s' % label)
    if size:
        print('Tamaño del payload: %d bytes' % size)
    if mode == 'video':
        payload = carve(image)
    elif mode == 'plain':
        n = len(image)
        payload = image[n - PLAIN_FOOTER - size:n - PLAIN_FOOTER]
    else:
        print('Contenido: cifrado; usa extract con la contraseña')
        return
    if zip_is_encrypted(payload):
        print('Contenido: ZIP cifrado; usa extract con la contraseña')
        return
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            for info in zf.infolist():
                print('%10d  %s' % (info.file_size, info.filename))
    except zipfile.BadZipFile:
        fail(4, 'El payload no es un ZIP válido')

command = sys.argv[1]
args = sys.argv[2:]
if command == 'hide':
    cmd_hide(args)
elif command == 'extract':
    cmd_extract(args)
elif command == 'inspect':
    cmd_inspect(args)
else:
    fail(1, 'Mandato interno desconocido: %s' % command)
PYCORE
}

run_core() {
  if [ "${QUIET:-0}" -eq 1 ]; then
    py_core "$@" >/dev/null
  else
    py_core "$@"
  fi
}

CONFIG=${HIDEPIC_CONFIG:-$HOME/.config/hidepic/hidepic.conf}
QUIET=0
DRY_RUN=0
COMMAND=''
IMAGE=''
SRC=''
OUT=''
PASS=''
PASS_SET=0
MODE=''
ITER=''

while [ "$#" -gt 0 ]; do
  case "$1" in
    hide|extract|inspect|help)
      [ -z "$COMMAND" ] || die "$E_USAGE" "Solo se admite un mandato"
      COMMAND=$1
      shift
      ;;
    --config) need_value "$@"; CONFIG=$2; shift 2 ;;
    --image) need_value "$@"; IMAGE=$2; shift 2 ;;
    --src) need_value "$@"; SRC=$2; shift 2 ;;
    --out) need_value "$@"; OUT=$2; shift 2 ;;
    --pass) need_value "$@"; PASS=$2; PASS_SET=1; shift 2 ;;
    --mode) need_value "$@"; MODE=$2; shift 2 ;;
    --quiet) QUIET=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) COMMAND=help; shift ;;
    --) shift; break ;;
    *) die "$E_USAGE" "Opción desconocida: $1" ;;
  esac
done

if [ "$COMMAND" = help ] || { [ -z "$COMMAND" ] && [ ! -t 0 ] && ! gui; }; then
  usage
  if [ "$COMMAND" = help ]; then exit 0; fi
  exit "$E_USAGE"
fi

init_config

if [ -z "$MODE" ]; then
  if [ -n "${HIDEPIC_MODE:-}" ]; then
    MODE=$HIDEPIC_MODE
  else
    MODE=$(config_get MODE secure "$CONFIG")
  fi
fi
if [ -z "$ITER" ]; then
  if [ -n "${HIDEPIC_ITER:-}" ]; then
    ITER=$HIDEPIC_ITER
  else
    ITER=$(config_get ITER 210000 "$CONFIG")
  fi
fi
case "$ITER" in
  ''|*[!0-9]*) die "$E_USAGE" "ITER debe ser un entero positivo" ;;
esac
[ "$ITER" -gt 0 ] || die "$E_USAGE" "ITER debe ser un entero positivo"

if [ -z "$COMMAND" ]; then
  if gui; then
    COMMAND=$(zenity --list --title='HidePic' --text='¿Qué deseas hacer?' \
      --column='Acción' 'hide' 'extract' 'inspect' 2>/dev/null) || exit 0
  else
    printf '1) hide  2) extract  3) inspect: ' >&2
    IFS= read -r choice || die "$E_USAGE" "Entrada agotada"
    case "$choice" in
      1) COMMAND=hide ;; 2) COMMAND=extract ;; 3) COMMAND=inspect ;;
      *) die "$E_USAGE" "Opción no válida: $choice" ;;
    esac
  fi
fi

if [ -z "$IMAGE" ]; then
  case "$COMMAND" in
    hide) IMAGE=$(pick_file 'Imagen portadora' 'Imágenes|*.png *.jpg *.jpeg *.bmp') ;;
    extract|inspect) IMAGE=$(pick_file 'Imagen con datos ocultos') ;;
  esac
fi
[ -n "$IMAGE" ] || die "$E_USAGE" "Falta --image"
[ -f "$IMAGE" ] || die "$E_VALIDATION" "No existe la imagen: $IMAGE"

case "$COMMAND" in
  hide)
    [ -n "$SRC" ] || SRC=$(pick_src)
    [ -n "$SRC" ] || die "$E_USAGE" "Falta --src"
    [ -f "$SRC" ] || [ -d "$SRC" ] || die "$E_VALIDATION" "No existe: $SRC"
    [ -n "$OUT" ] || OUT="${IMAGE%.*}_final.${IMAGE##*.}"
    [ "$PASS_SET" -eq 1 ] || PASS=$(prompt_pass)
    case "$MODE" in video|secure) ;; *) die "$E_USAGE" "Modo no válido: $MODE" ;; esac
    if [ "$DRY_RUN" -eq 1 ]; then
      log "hide: $IMAGE + $SRC -> $OUT (modo $MODE, ITER=$ITER)"
      exit 0
    fi
    run_core hide "$IMAGE" "$SRC" "$OUT" "$PASS" "$MODE" "$ITER"
    ;;
  extract)
    [ -n "$OUT" ] || OUT=$(pick_dir 'Carpeta de destino')
    [ -n "$OUT" ] || die "$E_USAGE" "Falta --out"
    [ "$PASS_SET" -eq 1 ] || PASS=$(prompt_pass)
    if [ "$DRY_RUN" -eq 1 ]; then
      log "extract: $IMAGE -> $OUT"
      exit 0
    fi
    run_core extract "$IMAGE" "$OUT" "$PASS" "$ITER"
    ;;
  inspect)
    [ -n "$PASS" ] || PASS=''
    run_core inspect "$IMAGE" "$PASS" "$ITER"
    ;;
  *)
    usage
    die "$E_USAGE" "Mandato no válido: $COMMAND"
    ;;
esac
