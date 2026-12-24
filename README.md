# HidePic

Ocultar y cifrar archivos dentro de imágenes PNG/JPG/BMP. Un script por sistema operativo, sin instalación de paquetes Python.

## Modos

| Modo | Resultado | Compatibilidad |
|---|---|---|
| `video` | `imagen + ZIP` concatenados. La imagen abre normal; 7-Zip/Archive Manager ve el ZIP al final. Con contraseña, el ZIP usa AES-256 de 7-Zip. | Windows y Linux |
| `secure` | El ZIP se cifra con AES-256-CBC antes de pegarlo; cabecera `GHID` con salt, IV, HMAC-SHA256 y longitud. Sin contraseña, la cabecera es de 14 bytes y el payload queda en claro. | Windows y Linux (mismo formato y KDF) |

Corrección al plan: el modo SEGURO sí es interoperable entre Windows y Linux. Ambos usan PBKDF2-HMAC-SHA256 con 210000 iteraciones, AES-256-CBC con padding PKCS7, HMAC sobre `salt || iv || ciphertext` y footer little-endian de 78 bytes.

## Linux

Dependencias: `bash`, `python3`, `openssl`. Opcionales: `7z` (ZIP con contraseña en modo `video`), `zenity` (GUI). `zip` y `unzip` no son necesarios.

```bash
chmod +x hidepic.sh

# modo seguro con contraseña
./hidepic.sh hide --image foto.png --src secreto/ --out foto_final.png \
  --pass 'clave' --mode secure

# inspeccionar y extraer
./hidepic.sh inspect --image foto_final.png
./hidepic.sh extract --image foto_final.png --out recuperado/ --pass 'clave'

# modo vídeo sin contraseña
./hidepic.sh hide --image foto.jpg --src nota.txt --out foto_final.jpg --mode video
./hidepic.sh extract --image foto_final.jpg --out recuperado/ --pass ''
```

Sin mandato se abre la GUI con Zenity; sin `DISPLAY` o `zenity` se muestran prompts por terminal. En la GUI, `hide` pregunta si lo que se oculta es un Archivo o una Carpeta, y el selector de imagen filtra PNG/JPG/BMP. `help` imprime todas las opciones y sale con código 0. `--out` nunca puede coincidir con la imagen portadora ni con el archivo original (se rechaza con código 2).

### Configuración

Archivo por defecto: `~/.config/hidepic/hidepic.conf` (se crea con valores iniciales).

```text
ITER=210000
MODE=secure
```

Precedencia: opciones de línea de comandos → variables `HIDEPIC_MODE` / `HIDEPIC_ITER` / `HIDEPIC_CONFIG` → archivo de configuración → valores por defecto. El archivo se analiza con una lista blanca de claves; nunca se ejecuta como shell. El contenedor interno siempre es ZIP (el modo VIDEO localiza el payload mediante el EOCD del ZIP).

Códigos de salida: `1` uso, `2` validación, `3` cifrado/contraseña, `4` E/S o dependencia, `5` sin datos ocultos. Los datos van a stdout; los errores a stderr.

### Instalación del lanzador

```bash
mkdir -p ~/.local/share/applications
cp hidepic.desktop ~/.local/share/applications/
chmod +x hidepic.sh
```

## Windows

Copiar `windows/HidePic.ps1`, `windows/HidePic.bat` y `windows/config.json` en la misma carpeta y ejecutar `HidePic.bat`. Requiere PowerShell 5.1 con .NET Framework 4.x (estándar en Windows 10+): el PBKDF2-HMAC-SHA256 se compila con `Add-Type` al arrancar para que 210000 iteraciones tarden menos de un segundo. 7-Zip solo se necesita para el modo `video` con contraseña. La GUI y la CLI de Linux comparten formato y KDF, así que un contenedor `secure` creado en un sistema se abre en el otro.

`config.json` admite `iterations`, `tempFolder`, `detect7z`, `mode` y `password`.

La primera vez que se abre `HidePic.bat` se pide la contraseña que se usará por defecto (con confirmación) y se guarda cifrada con DPAPI del usuario actual (`CurrentUser`), nunca en texto plano. El campo «Contraseña» de la ventana se rellena automáticamente y se puede editar para una operación concreta; el botón «Cambiar contraseña» permite sustituir la guardada en cualquier momento. Cambiarla no reencripta las imágenes ya creadas: para extraerlas se debe escribir la contraseña que tenían al ocultarlas. Si el archivo `config.json` se copia a otro usuario de Windows, DPAPI no puede descifrarla y se vuelve a pedir al arrancar.

## Formato del contenedor

```text
[bytes originales de la imagen][payload][footer GHID]
```

Footer SEGURO (78 bytes, little-endian): `GHID`(4) | `version`(1) | `flags`(1: 1=AES, 0=claro) | `salt`(16) | `iv`(16) | `hmac`(32) | `payloadLen`(8).
Footer claro (14 bytes): `GHID`(4) | `version`(1) | `flags`(0) | `payloadLen`(8).
Modo VIDEO: sin footer; el ZIP se localiza buscando el EOCD `PK\x05\x06` desde el final y calculando `zipStart = posEOCD - sizeCD - offsetCD`.

## Seguridad y límites

- Ocultar no equivale a cifrar: `binwalk`, `file`, `xxd` o el tamaño delatan el contenedor. Usa `secure` cuando importe la confidencialidad.
- Nunca se degrada a ZipCrypto: si falta 7-Zip para un ZIP cifrado, la herramienta falla con un mensaje claro.
- La contraseña se pasa como argumento en CLI; en equipos compartidos puede quedar visible en la lista de procesos. La GUI usa un campo de contraseña.
- Las rutas del ZIP se validan antes de extraer para evitar `../` y rutas absolutas (zip-slip).
- Rechaza imágenes que ya contengan datos ocultos y cabeceras de imagen inválidas.
- Las redes sociales recomprimen las imágenes y destruyen el payload. Envía siempre como archivo adjunto.
- Uso legal y ético: solo con archivos propios o con consentimiento.

## Pruebas

```bash
bash tests/run-tests.sh
```

Cubre carrusel JPG/PNG/BMP, archivo y carpeta, round-trip de los tres modos, HMAC y contraseña errónea, alteración del ciphertext, ZIP AES con 7-Zip, formatos ya ocultos, códigos de salida, `dry-run`, precedencia de configuración, `help` (con y sin TTY) y las protecciones de `--out`. La derivación de claves del lado Windows se verificó replicando su estructura PBKDF2 contra los vectores de prueba publicados y contra `hashlib.pbkdf2_hmac`. La parte visual (Zenity y WinForms) se comprueba manualmente con una lista de pasos: elegir imagen, elegir archivo/carpeta, introducir contraseña, ocultar, extraer y verificar el resultado. En Windows, además: borrar `password` de `config.json`, abrir `HidePic.bat`, confirmar que pide contraseña al arrancar y que la precarga en el campo; pulsar «Cambiar contraseña», cambiarla y verificar que se guarda tras cerrar y reabrir, y que un archivo ocultado con la anterior se extrae escribiendo esa contraseña anterior en el campo.
