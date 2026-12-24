# 📦 PLAN COMPLETO — App "HidePic" (ocultar + cifrar archivos dentro de imágenes)

## 0. Visión general y decisiones de diseño

| Aspecto | Windows | Linux (Ubuntu/Debian) |
|---|---|---|
| **Lenguaje** | PowerShell 5.1+ (WinForms GUI) | Bash + Zenity (GUI) / CLI fallback |
| **Imagen portadora** | `.jpg`, `.png`, `.bmp` | `.png`, `.jpg` |
| **Contenedor de payload** | `.zip` | `.zip` o `.tar.gz` |
| **Cifrado** | AES-256-CBC + HMAC-SHA256 (nativo .NET, sin dependencias) | OpenSSL AES-256-CBC + PBKDF2 |
| **Dependencias** | Ninguna obligatoria (7-Zip opcional) | `zip`, `openssl`, `zenity` (`7z` opcional) |
| **Autonomía** | Un solo `.ps1` + `.bat` + `config.json` | Un solo `.sh` + `hidepic.conf` + `.desktop` |

**Dos modos de operación (ambos OS):**

1. **Modo VIDEO (compatible 7-Zip)** — igual que el video: `imagen + zip` concatenados. La imagen abre normal; 7-Zip ve el ZIP al final. Si hay contraseña, el ZIP se cifra con AES-256 (7-Zip en Windows, `zip -Z aes256`/`7z` en Linux).
2. **Modo SEGURO (autónomo)** — el ZIP/TAR se cifra con AES-256 **antes** de pegarlo, con una cabecera propia (`GHID`). Solo la app puede extraerlo. Esto sí es **cifrado real**, no solo ocultación.

> ⚠️ El modo SEGURO no es interoperable entre Windows y Linux (derivación de claves distinta). El modo VIDEO **sí** lo es.

---

## 1. Especificación del formato contenedor

```
[ bytes originales de la imagen ][ payload ][ footer (solo modo SEGURO) ]
```

**Footer GHID (14 bytes, little-endian, Linux / 78 bytes Windows):**
```
"GHID" (4) | version (1) | flags (1: 1=AES) | salt(16) | iv(16) | hmac(32) | payloadLen(8)  ← Windows
"GHID" (4) | version (1) | flags (1)        | payloadLen(8)                                   ← Linux (openssl lleva su salt interno)
```

**Extracción modo VIDEO:** buscar la firma `PK\x05\x06` (EOCD) desde el final → `zipStart = posEOCD − sizeCD − offsetCD` → cortar desde ahí.

---

## 2. 🪟 Versión Windows — `HidePic.ps1`

```powershell
# HidePic.ps1 — Ocultar y cifrar archivos dentro de imágenes (Windows)
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.IO.Compression.FileSystem

$CFG = "$PSScriptRoot\config.json"
$defaults = @{ iterations=210000; tempFolder="$env:LOCALAPPDATA\HidePic\tmp"; detect7z=$true }
if (Test-Path $CFG) { $config = Get-Content $CFG -Raw | ConvertFrom-Json }
else { $config = [pscustomobject]$defaults; $config | ConvertTo-Json | Set-Content $CFG }
New-Item -ItemType Directory -Force -Path $config.tempFolder | Out-Null

function Find-7z {
    if (-not $config.detect7z) { return $null }
    foreach ($p in "C:\Program Files\7-Zip\7z.exe","C:\Program Files (x86)\7-Zip\7z.exe") {
        if (Test-Path $p) { return $p } }
    $c = Get-Command 7z -ErrorAction SilentlyContinue; if ($c) { return $c.Source }
    return $null
}

function New-ZipFrom($src, $zipPath) {
    if (Test-Path $zipPath) { Remove-Item $zipPath }
    if ((Get-Item $src).PSIsContainer) {
        [System.IO.Compression.ZipFile]::CreateFromDirectory($src, $zipPath)
    } else {
        $z = [System.IO.Compression.ZipFile]::Open($zipPath,'Create')
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z,$src,(Split-Path $src -Leaf)) | Out-Null
        $z.Dispose()
    }
}

function Protect([byte[]]$data, [string]$pass) {
    $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
    $salt=New-Object byte[] 16; $iv=New-Object byte[] 16; $rng.GetBytes($salt); $rng.GetBytes($iv)
    $kdf=New-Object Security.Cryptography.Rfc2898DeriveBytes($pass,$salt,$config.iterations,'SHA256')
    $encKey=$kdf.GetBytes(32); $macKey=$kdf.GetBytes(32)
    $aes=[Security.Cryptography.Aes]::Create(); $aes.Key=$encKey; $aes.IV=$iv
    $aes.Mode='CBC'; $aes.Padding='PKCS7'
    $ct=$aes.CreateEncryptor().TransformFinalBlock($data,0,$data.Length)
    $hmac=New-Object Security.Cryptography.HMACSHA256(,$macKey)
    $tag=$hmac.ComputeHash(($salt+$iv+$ct))
    $footer=[byte[]]([Text.Encoding]::ASCII.GetBytes("GHID")+@(1,1)+$salt+$iv+$tag+
        [BitConverter]::GetBytes([long]$ct.Length))
    return ,($ct+$footer)
}

function Unprotect([byte[]]$all, [string]$pass) {
    $fl=78; if ($all.Length -lt $fl) { throw "Archivo sin datos ocultos" }
    $footer=$all[($all.Length-$fl)..($all.Length-1)]
    if ([Text.Encoding]::ASCII.GetString($footer[0..3]) -ne "GHID") { throw "Firma GHID no encontrada" }
    $len=[BitConverter]::ToInt64($footer,70)
    $ct=$all[($all.Length-$fl-$len)..($all.Length-$fl-1)]
    $salt=$footer[6..21]; $iv=$footer[22..37]; $tag=$footer[38..69]
    $kdf=New-Object Security.Cryptography.Rfc2898DeriveBytes($pass,$salt,$config.iterations,'SHA256')
    $encKey=$kdf.GetBytes(32); $macKey=$kdf.GetBytes(32)
    $hmac=New-Object Security.Cryptography.HMACSHA256(,$macKey)
    if (-not [Linq.Enumerable]::SequenceEqual($hmac.ComputeHash($salt+$iv+$ct), $tag)) { throw "Contraseña incorrecta o archivo alterado" }
    $aes=[Security.Cryptography.Aes]::Create(); $aes.Key=$encKey; $aes.IV=$iv; $aes.Mode='CBC'; $aes.Padding='PKCS7'
    return $aes.CreateDecryptor().TransformFinalBlock($ct,0,$ct.Length)
}

function Carve-Zip([byte[]]$all, $outZip) {   # extracción modo VIDEO
    for ($i=$all.Length-22; $i -ge 0; $i--) {
        if ($all[$i] -eq 0x50 -and $all[$i+1] -eq 0x4B -and $all[$i+2] -eq 0x05 -and $all[$i+3] -eq 0x06) {
            $sizeCD=[BitConverter]::ToUInt32($all,$i+12); $offCD=[BitConverter]::ToUInt32($all,$i+16)
            $start=$i-$sizeCD-$offCD
            [IO.File]::WriteAllBytes($outZip, $all[$start..($all.Length-1)])
            return $true
        }
    }
    return $false
}

function Hide {
    $img=$txtImg.Text; $src=$txtSrc.Text; $out=$txtOut.Text; $pass=$txtPass.Text
    if (-not (Test-Path $img) -or -not (Test-Path $src)) { [Forms.MessageBox]::Show("Faltan archivos"); return }
    $zip=Join-Path $config.tempFolder "p.zip"
    if ($chk7z.Checked) {
        $z7=Find-7z
        if ($z7 -and $pass) { & $z7 a -tzip "-p$pass" -mhe=on -mem=AES256 $zip $src | Out-Null }
        else { if ($pass) { [Forms.MessageBox]::Show("7-Zip no encontrado: el ZIP quedará SIN contraseña","Aviso") }; New-ZipFrom $src $zip }
        Copy-Item $img $out; $a=[IO.File]::OpenWrite($out); $a.Seek(0,'End')|Out-Null
        $b=[IO.File]::OpenRead($zip); $b.CopyTo($a); $a.Close(); $b.Close()
    } else {
        New-ZipFrom $src $zip
        $payload = if ($pass) { Protect ([IO.File]::ReadAllBytes($zip)) $pass } else { [IO.File]::ReadAllBytes($zip) + [byte[]]([Text.Encoding]::ASCII.GetBytes("GHID")+@(1,0)+[BitConverter]::GetBytes([long]([IO.File]::ReadAllBytes($zip)).Length)) }
        Copy-Item $img $out; $a=[IO.File]::OpenWrite($out); $a.Seek(0,'End')|Out-Null
        $a.Write($payload,0,$payload.Length); $a.Close()
    }
    [Forms.MessageBox]::Show("✔ Listo: $out","HidePic")
}

function Extract {
    $f=$txtExt.Text; $pass=$txtPass.Text
    if (-not (Test-Path $f)) { [Forms.MessageBox]::Show("No existe el archivo"); return }
    $all=[IO.File]::ReadAllBytes($f); $dir=[Forms.FolderBrowserDialog]::new()
    if ($dir.ShowDialog() -ne 'OK') { return }
    $tail=$all[($all.Length-4)..($all.Length-1)]
    if ([Text.Encoding]::ASCII.GetString($tail) -eq "GHID") {   # modo seguro
        $zip=Join-Path $dir.SelectedPath "secreto.zip"
        [IO.File]::WriteAllBytes($zip,(Unprotect $all $pass)); [Diagnostics.Process]::Start("explorer.exe",$dir.SelectedPath)
    } elseif (Carve-Zip $all (Join-Path $dir.SelectedPath "secreto.zip")) { [Diagnostics.Process]::Start("explorer.exe",$dir.SelectedPath) }
    else { [Forms.MessageBox]::Show("No hay datos ocultos en este archivo") }
}

# ---------- GUI ----------
$w=[Forms.Form]::new(); $w.Text="HidePic — HACK #9 (DevG2 style)"; $w.Size=New-Object Drawing.Size(640,420); $w.StartPosition='CenterScreen'
$y=15; function Row($label,$var){ $l=[Forms.Label]::new(); $l.Text=$label; $l.Location=New-Object Drawing.Point(15,$y+4); $l.Width=110
    $t=[Forms.TextBox]::new(); $t.Location=New-Object Drawing.Point(130,$y); $t.Width=380; $t.ReadOnly=$true
    $b=[Forms.Button]::new(); $b.Text="..."; $b.Location=New-Object Drawing.Point(520,$y); $b.Width=60; $b.Tag=$t
    $w.Controls.AddRange(@($l,$t,$b)); $y+=38; Set-Variable $var $t -Scope Script }
Row "Imagen:" txtImg; Row "Archivos/Carpeta:" txtSrc; Row "Guardar como:" txtOut; Row "Abrir (extraer):" txtExt
$l=[Forms.Label]::new(); $l.Text="Contraseña:"; $l.Location=New-Object Drawing.Point(15,$y+4)
$txtPass=[Forms.TextBox]::new(); $txtPass.Location=New-Object Drawing.Point(130,$y); $txtPass.Width=380; $txtPass.UseSystemPasswordChar=$true
$chk7z=[Forms.CheckBox]::new(); $chk7z.Text="Modo VIDEO (ZIP visible en 7-Zip)"; $chk7z.Location=New-Object Drawing.Point(130,$y+32); $chk7z.Checked=$true
$w.Controls.AddRange(@($l,$txtPass,$chk7z)); $y+=62
$bHide=[Forms.Button]::new(); $bHide.Text="🔒 OCULTAR"; $bHide.Location=New-Object Drawing.Point(130,$y); $bHide.Width=180; $bHide.Add_Click({Hide})
$bExt=[Forms.Button]::new(); $bExt.Text="🔓 EXTRAER"; $bExt.Location=New-Object Drawing.Point(330,$y); $bExt.Width=180; $bExt.Add_Click({Extract})
$w.Controls.AddRange(@($bHide,$bExt))
foreach ($c in $w.Controls) { if ($c -is [Forms.Button] -and $c.Tag) { $c.Add_Click({
    $t=$this.Tag; $d=if ($t -eq $txtOut) {[Forms.SaveFileDialog]::new()} elseif ($t -eq $txtSrc) {[Forms.FolderBrowserDialog]::new()} else {[Forms.OpenFileDialog]::new()}
    if ($d -is [Forms.OpenFileDialog]) { $d.Filter="Imágenes|*.jpg;*.jpeg;*.png;*.bmp|Todos|*.*" }
    if ($d -is [Forms.SaveFileDialog]) { $d.Filter="Imagen|*.jpg;*.png"; $d.FileName="foto_final.jpg" }
    if ($d.ShowDialog() -eq 'OK') { $t.Text = if ($d -is [Forms.FolderBrowserDialog]) {$d.SelectedPath} else {$d.FileName} } }) } }
[Forms.Application]::Run($w)
```

**`HidePic.bat` (lanzador autónomo):**
```bat
@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0HidePic.ps1"
```

---

## 3. 🐧 Versión Linux — `hidepic.sh`

```bash
#!/usr/bin/env bash
# hidepic.sh — Ocultar/cifrar archivos en imágenes (Ubuntu/Debian)
CONF="$HOME/.config/hidepic/hidepic.conf"
mkdir -p "$(dirname "$CONF")"
[ -f "$CONF" ] || cat > "$CONF" <<EOF
ITER=200000
CARRIER_EXT=png
PAYLOAD_EXT=zip
EOF
source "$CONF"

gui() { command -v zenity >/dev/null && [ -n "$DISPLAY" ]; }
pick_file()  { gui && zenity --file-selection --title="$1" || echo "$2"; }
ask_pass()   { gui && zenity --password --title="Contraseña (opcional)" || read -rs -p "Contraseña: " -r p && echo "$p"; }
msg()        { gui && zenity --info --text="$1" || echo "$1"; }

hide() {
  img=$(pick_file "Elige la imagen" ""); [ -z "$img" ] && exit 1
  src=$(pick_file "Archivo o carpeta a ocultar" ""); [ -z "$src" ] && exit 1
  pass=$(ask_pass); out="${img%.*}_final.${img##*.}"
  tmp=$(mktemp -d); zip="$tmp/secreto.zip"
  if [ -n "$pass" ]; then
    if command -v 7z >/dev/null; then 7z a -tzip -p"$pass" -mhe=on -mem=AES256 "$zip" "$src" >/dev/null
    elif zip -Z aes256 -e -P "$pass" "$zip" "$src" >/dev/null 2>&1; then :
    else msg "⚠ zip sin AES: cifrado débil (ZipCrypto)"; zip -r -P "$pass" "$zip" "$src" >/dev/null; fi
  else zip -r "$zip" "$src" >/dev/null; fi
  cat "$img" "$zip" > "$out"; rm -rf "$tmp"
  msg "✔ Creado: $out  (ábrelo con 7-Zip/Archive Manager para ver los archivos)"
}

extract() {
  f=$(pick_file "Archivo con datos ocultos" ""); [ -z "$f" ] && exit 1
  dir=$(gui && zenity --file-selection --directory || read -p "Carpeta destino: " -r d && echo "$d")
  [ -z "$dir" ] && exit 1
  # Carvar el ZIP mediante EOCD (python3 viene en Ubuntu)
  python3 - "$f" "$dir/secreto.zip" <<'PY'
import sys
data=open(sys.argv[1],'rb').read()
i=data.rfind(b'PK\x05\x06')
assert i>0, "No hay ZIP oculto"
import struct
sizeCD,offCD=struct.unpack('<II',data[i+12:i+20])
open(sys.argv[2],'wb').write(data[i-sizeCD-offCD:])
PY
  [ $? -eq 0 ] || { msg "✘ No se encontró ZIP oculto"; exit 1; }
  pass=$(ask_pass)
  if [ -n "$pass" ]; then unzip -P "$pass" -d "$dir" "$dir/secreto.zip"
  else unzip -d "$dir" "$dir/secreto.zip"; fi
  msg "✔ Extraído en $dir"
}

case "${1:-menu}" in
  hide) hide;; extract) extract;;
  *) gui && (choice=$(zenity --list --title="HidePic" --text="¿Qué deseas hacer?" \
        --column="Acción" "🔒 Ocultar archivos en imagen" "🔓 Extraer archivos ocultos")
      [ "$choice" = "🔒 Ocultar archivos en imagen" ] && hide || extract)
     || { echo "Uso: $0 {hide|extract}"; };
esac
```

**Instalación Linux:**
```bash
chmod +x hidepic.sh
sudo apt install zenity zip p7zip-full   # p7zip opcional pero recomendado
# Lanzador de escritorio: /home/tu/.local/share/applications/hidepic.desktop
[Desktop Entry]
Name=HidePic
Exec=/ruta/hidepic.sh
Icon=image-x-generic
Type=Application
Categories=Utility;
```

---

## 4. Fases del plan de desarrollo

| Fase | Tarea | Criterio de éxito |
|---|---|---|
| **1. Núcleo** | Concatenación `cat`/`copy /b` + carving EOCD | Round-trip: ocultar → extraer → checksum idéntico |
| **2. GUI** | WinForms / Zenity con selector de imagen | Usuario elige imagen, carpeta, destino y contraseña |
| **3. Cifrado** | AES-256 (7-Zip/zip AES + modo GHID propio) | Contraseña incorrecta → error HMAC, no datos corruptos |
| **4. Configurable** | `config.json` / `hidepic.conf` | Cambiar extensiones, iteraciones PBKDF2, modo por defecto sin tocar código |
| **5. Robustez** | Validaciones: imagen válida, disco lleno, archivo ya oculto, UTF-8 en rutas | Sin crashes; mensajes claros |
| **6. Pruebas** | Portadores JPG/PNG/BMP; payload carpeta vs archivo; abrir resultado en visor de fotos y en 7-Zip | La imagen se ve normal en todos los visores |
| **7. Distribución** | Carpeta autónoma (script + launcher + config + README) | Copiar y ejecutar sin instalar nada |

---

## 5. ⚠️ Advertencias (léelas antes de usar)

1. **Redes sociales destruyen el oculto**: WhatsApp/Instagram/Facebook recomprimen imágenes y eliminan el payload. Envía solo como **archivo adjunto** (correo, USB, nube).
2. **Ocultar ≠ seguro**: `binwalk`, `file`, `xxd` o el simple tamaño del archivo delatan el contenido. Por eso existe el **modo SEGURO** con AES-256 real.
3. **PNG funciona** porque los decoders ignoran datos tras el chunk `IEND`; JPG tras el marcador `FF D9`.
4. **Uso legal/ético**: solo con tus propios archivos o con consentimiento. Ocultar datos para evadir controles de una empresa o institución puede ser causa de despido o delito.
5. **Copia de seguridad**: guarda siempre el ZIP original hasta verificar que la extracción funciona.
