$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type -AssemblyName System.Security

$cfgPath = Join-Path $PSScriptRoot 'config.json'
$defaults = [ordered]@{
  iterations = 210000
  tempFolder = Join-Path $env:LOCALAPPDATA 'HidePic\tmp'
  detect7z   = $true
  mode       = 'secure'
  password   = ''
}
if (Test-Path $cfgPath) {
  $cfg = Get-Content $cfgPath -Raw | ConvertFrom-Json
} else {
  $cfg = [pscustomobject]$defaults
  $cfg | ConvertTo-Json | Set-Content $cfgPath
}
foreach ($key in $defaults.Keys) {
  if ($cfg.PSObject.Properties.Name -notcontains $key) {
    $cfg | Add-Member -NotePropertyName $key -NotePropertyValue $defaults[$key]
  }
}
$iterCheck = 0
if (-not [int]::TryParse([string]$cfg.iterations, [ref]$iterCheck) -or $iterCheck -lt 1) {
  throw 'iterations debe ser un entero positivo en config.json'
}
$cfg.iterations = $iterCheck
$cfg.tempFolder = [Environment]::ExpandEnvironmentVariables([string]$cfg.tempFolder)
New-Item -ItemType Directory -Force -Path $cfg.tempFolder | Out-Null

function Join-Bytes {
  param([object[]]$Parts)
  $ms = [IO.MemoryStream]::new()
  foreach ($part in $Parts) {
    if ($null -eq $part) { continue }
    if ($part -is [byte[]]) {
      $ms.Write($part, 0, $part.Length)
    } elseif ($part -is [string]) {
      $bytes = [Text.Encoding]::ASCII.GetBytes($part)
      $ms.Write($bytes, 0, $bytes.Length)
    } elseif ($part -is [long] -or $part -is [int64]) {
      $bytes = [BitConverter]::GetBytes([int64]$part)
      $ms.Write($bytes, 0, 8)
    } else {
      $ms.WriteByte([byte]$part)
    }
  }
  return ,$ms.ToArray()
}

function Slice-Bytes([byte[]]$Data, [int]$Start, [int]$Length) {
  $out = New-Object byte[] $Length
  [Array]::Copy($Data, $Start, $out, 0, $Length)
  return ,$out
}

# PBKDF2-HMAC-SHA256 compilado (el bucle en PowerShell puro tardaría minutos
# con 210000 iteraciones). Coincide byte a byte con hashlib.pbkdf2_hmac de
# Python y con Rfc2898DeriveBytes(SHA256) para mantener la interoperabilidad.
$kdfSource = @'
using System;
using System.Security.Cryptography;

namespace HidePic {
  public static class Kdf {
    public static byte[] Derive(string password, byte[] salt, int iterations, int length) {
      if (iterations < 1) throw new ArgumentOutOfRangeException("iterations");
      byte[] pwd = System.Text.Encoding.UTF8.GetBytes(password);
      using (HMACSHA256 hmac = new HMACSHA256(pwd)) {
        byte[] result = new byte[length];
        int offset = 0;
        for (int block = 1; offset < length; block++) {
          byte[] blockIndex = new byte[] {
            (byte)(block >> 24), (byte)(block >> 16), (byte)(block >> 8), (byte)block
          };
          byte[] input = new byte[salt.Length + 4];
          Array.Copy(salt, 0, input, 0, salt.Length);
          Array.Copy(blockIndex, 0, input, salt.Length, 4);
          byte[] u = hmac.ComputeHash(input);
          byte[] t = (byte[])u.Clone();
          for (int round = 1; round < iterations; round++) {
            u = hmac.ComputeHash(u);
            for (int i = 0; i < t.Length; i++) {
              t[i] ^= u[i];
            }
          }
          int copy = Math.Min(t.Length, length - offset);
          Array.Copy(t, 0, result, offset, copy);
          offset += copy;
        }
        return result;
      }
    }
  }
}
'@
try {
  Add-Type -TypeDefinition $kdfSource -ReferencedAssemblies @('System', 'System.Core') -ErrorAction Stop
} catch {
  throw 'No se puede compilar el módulo PBKDF2; se requiere PowerShell 5.1 con .NET Framework 4.x'
}

function New-Keys([string]$Password, [byte[]]$Salt, [int]$Iterations) {
  return ,[HidePic.Kdf]::Derive($Password, $Salt, $Iterations, 64)
}

function Find-7z {
  if (-not $cfg.detect7z) { return $null }
  foreach ($path in @('C:\Program Files\7-Zip\7z.exe', 'C:\Program Files (x86)\7-Zip\7z.exe')) {
    if (Test-Path $path) { return $path }
  }
  $cmd = Get-Command 7z -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  return $null
}

function New-ZipFrom([string]$Source, [string]$ZipPath) {
  if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
  if (Test-Path $Source -PathType Container) {
    [IO.Compression.ZipFile]::CreateFromDirectory($Source, $ZipPath, [IO.Compression.CompressionLevel]::Optimal, $false)
  } else {
    $zip = [IO.Compression.ZipFile]::Open($ZipPath, 'Create')
    try {
      [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $Source, (Split-Path $Source -Leaf)) | Out-Null
    } finally {
      $zip.Dispose()
    }
  }
}

function Protect([byte[]]$Data, [string]$Password) {
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
  $salt = New-Object byte[] 16
  $iv = New-Object byte[] 16
  $rng.GetBytes($salt)
  $rng.GetBytes($iv)
  $keys = New-Keys $Password $salt ([int]$cfg.iterations)
  $encKey = Slice-Bytes $keys 0 32
  $macKey = Slice-Bytes $keys 32 32
  $aes = [Security.Cryptography.Aes]::Create()
  $aes.Key = $encKey
  $aes.IV = $iv
  $aes.Mode = [Security.Cryptography.CipherMode]::CBC
  $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
  $cipher = $aes.CreateEncryptor().TransformFinalBlock($Data, 0, $Data.Length)
  $tag = [Security.Cryptography.HMACSHA256]::new($macKey).ComputeHash((Join-Bytes @($salt, $iv, $cipher)))
  $footer = Join-Bytes @('GHID', 1, 1, $salt, $iv, $tag, [long]$cipher.Length)
  return ,(Join-Bytes @($cipher, $footer))
}

function Protect-Plain([byte[]]$Data) {
  $footer = Join-Bytes @('GHID', 1, 0, [long]$Data.Length)
  return ,(Join-Bytes @($Data, $footer))
}

function Unprotect([byte[]]$All, [string]$Password) {
  $fl = 78
  $n = $All.Length
  if ($n -lt $fl) { throw 'Archivo sin datos ocultos' }
  $footer = Slice-Bytes $All ($n - $fl) $fl
  if ([Text.Encoding]::ASCII.GetString($footer, 0, 4) -ne 'GHID') { throw 'Firma GHID no encontrada' }
  if ($footer[4] -ne 1) { throw 'Versión de contenedor no soportada' }
  if ($footer[5] -ne 1) { throw 'Este contenedor no está cifrado' }
  $length = [BitConverter]::ToInt64($footer, 70)
  if ($length -le 0 -or $length -gt ($n - $fl)) { throw 'Payload inválido' }
  $cipher = Slice-Bytes $All ($n - $fl - $length) $length
  $salt = Slice-Bytes $footer 6 16
  $iv = Slice-Bytes $footer 22 16
  $tag = Slice-Bytes $footer 38 32
  $keys = New-Keys $Password $salt ([int]$cfg.iterations)
  $encKey = Slice-Bytes $keys 0 32
  $macKey = Slice-Bytes $keys 32 32
  $expected = [Security.Cryptography.HMACSHA256]::new($macKey).ComputeHash((Join-Bytes @($salt, $iv, $cipher)))
  if (-not [Linq.Enumerable]::SequenceEqual([byte[]]$expected, [byte[]]$tag)) {
    throw 'Contraseña incorrecta o archivo alterado'
  }
  $aes = [Security.Cryptography.Aes]::Create()
  $aes.Key = $encKey
  $aes.IV = $iv
  $aes.Mode = [Security.Cryptography.CipherMode]::CBC
  $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
  return ,$aes.CreateDecryptor().TransformFinalBlock($cipher, 0, $cipher.Length)
}

function Get-PlainFooter([byte[]]$All) {
  $n = $All.Length
  if ($n -lt 14) { return $null }
  $tail = Slice-Bytes $All ($n - 14) 14
  if ([Text.Encoding]::ASCII.GetString($tail, 0, 4) -ne 'GHID') { return $null }
  if ($tail[4] -ne 1 -or $tail[5] -ne 0) { return $null }
  $length = [BitConverter]::ToInt64($tail, 6)
  if ($length -le 0 -or $length -gt ($n - 14)) { return $null }
  return ,(Slice-Bytes $All ($n - 14 - $length) $length)
}

function Carve-Zip([byte[]]$All, [string]$OutZip) {
  $n = $All.Length
  if ($n -lt 22) { return $false }
  for ($i = $n - 22; $i -ge 0; $i--) {
    if ($All[$i] -eq 0x50 -and $All[$i + 1] -eq 0x4B -and $All[$i + 2] -eq 0x05 -and $All[$i + 3] -eq 0x06) {
      $comment = [BitConverter]::ToUInt16($All, $i + 20)
      if ($i + 22 + $comment -ne $n) { continue }
      $sizeCd = [BitConverter]::ToUInt32($All, $i + 12)
      $offCd = [BitConverter]::ToUInt32($All, $i + 16)
      $start = $i - $sizeCd - $offCd
      if ($start -lt 0 -or $start -ge $i -or $All[$start] -ne 0x50) { continue }
      $fs = [IO.File]::Open($OutZip, 'Create', 'Write', 'None')
      try { $fs.Write($All, $start, $n - $start) } finally { $fs.Close() }
      return $true
    }
  }
  return $false
}

# Replica la detección de hidepic.sh: footer SEGURO (78 bytes), footer claro
# (14 bytes) o ZIP localizable al final (modo VIDEO). $true = ya hay payload.
function Test-Hidden([byte[]]$All) {
  $n = $All.Length
  if ($n -ge 78) {
    $f = Slice-Bytes $All ($n - 78) 78
    if ([Text.Encoding]::ASCII.GetString($f, 0, 4) -eq 'GHID' -and $f[4] -eq 1 -and ($f[5] -eq 0 -or $f[5] -eq 1)) {
      $size = [BitConverter]::ToInt64($f, 70)
      if ($size -gt 0 -and $size -le ($n - 78)) { return $true }
    }
  }
  if ($n -ge 14) {
    $f = Slice-Bytes $All ($n - 14) 14
    if ([Text.Encoding]::ASCII.GetString($f, 0, 4) -eq 'GHID' -and $f[4] -eq 1 -and $f[5] -eq 0) {
      $size = [BitConverter]::ToInt64($f, 6)
      if ($size -gt 0 -and $size -le ($n - 14)) { return $true }
    }
  }
  if ($n -ge 22) {
    $sig = 'PK' + [char]0x05 + [char]0x06
    $text = [Text.Encoding]::GetEncoding(28591).GetString($All)
    $pos = $text.LastIndexOf($sig, [StringComparison]::Ordinal)
    if ($pos -ge 0) {
      $comment = [BitConverter]::ToUInt16($All, $pos + 20)
      if ($pos + 22 + $comment -eq $n) {
        $sizeCd = [BitConverter]::ToUInt32($All, $pos + 12)
        $offCd = [BitConverter]::ToUInt32($All, $pos + 16)
        $start = $pos - $sizeCd - $offCd
        if ($start -ge 0 -and $start -lt $pos -and $All[$start] -eq 0x50 -and $All[$start + 1] -eq 0x4B) { return $true }
      }
    }
  }
  return $false
}

# Bloquea zip-slip: rutas absolutas, '..' y unidades en la primera ruta.
function Test-SafeZipNames([string]$ZipPath) {
  $zip = [IO.Compression.ZipFile]::OpenRead($ZipPath)
  try {
    foreach ($entry in $zip.Entries) {
      $name = $entry.FullName -replace '\\', '/'
      if ($name.StartsWith('/') -or $name -match '(^|/)\.\.(/|$)' -or $name.Split('/')[0].Contains(':')) {
        throw "Entrada ZIP insegura: $($entry.FullName)"
      }
    }
  } finally {
    $zip.Dispose()
  }
}

function Append-Bytes([string]$Path, [byte[]]$Data) {
  $fs = [IO.File]::Open($Path, 'Append', 'Write', 'None')
  try { $fs.Write($Data, 0, $Data.Length) } finally { $fs.Close() }
}

function Hide-Data([string]$Image, [string]$Source, [string]$Output, [string]$Password, [bool]$VideoMode) {
  if (-not (Test-Path $Image -PathType Leaf)) { throw 'No existe la imagen' }
  if (-not ((Test-Path $Source -PathType Leaf) -or (Test-Path $Source -PathType Container))) { throw 'No existe el archivo o carpeta' }
  $imgFull = [IO.Path]::GetFullPath($Image)
  $outFull = [IO.Path]::GetFullPath($Output)
  $srcFull = [IO.Path]::GetFullPath($Source)
  if ($outFull -eq $imgFull) { throw 'La salida no puede ser la misma imagen' }
  if ($outFull -eq $srcFull) { throw 'La salida no puede ser el archivo o carpeta original' }
  $all = [IO.File]::ReadAllBytes($Image)
  if ($all.Length -lt 8) { throw 'La imagen debe ser PNG, JPG o BMP' }
  $header = Slice-Bytes $all 0 8
  $png = ($header[0] -eq 0x89 -and $header[1] -eq 0x50 -and $header[2] -eq 0x4E -and $header[3] -eq 0x47)
  $jpg = ($header[0] -eq 0xFF -and $header[1] -eq 0xD8 -and $header[2] -eq 0xFF)
  $bmp = ($header[0] -eq 0x42 -and $header[1] -eq 0x4D)
  if (-not ($png -or $jpg -or $bmp)) { throw 'La imagen debe ser PNG, JPG o BMP' }
  if (Test-Hidden $all) { throw 'La imagen ya contiene datos ocultos' }
  $zip = Join-Path $cfg.tempFolder 'payload.zip'
  if ($VideoMode -and $Password) {
    $z7 = Find-7z
    if (-not $z7) { throw '7-Zip no encontrado: usa el modo SEGURO o instala 7-Zip' }
    if (Test-Path $zip) { Remove-Item $zip -Force }
    & $z7 a -tzip "-p$Password" -mem=AES256 $zip $Source | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $zip)) { throw '7-Zip no pudo crear el ZIP cifrado' }
    $concealed = [IO.File]::ReadAllBytes($zip)
  } else {
    New-ZipFrom $Source $zip
    $payload = [IO.File]::ReadAllBytes($zip)
    if ($VideoMode) {
      $concealed = $payload
    } elseif ($Password) {
      $concealed = Protect $payload $Password
    } else {
      $concealed = Protect-Plain $payload
    }
  }
  Copy-Item $Image $Output -Force
  Append-Bytes $Output $concealed
  [Forms.MessageBox]::Show("Listo: $Output", 'HidePic')
}

function Extract-Data([string]$File, [string]$Destination, [string]$Password) {
  if (-not (Test-Path $File -PathType Leaf)) { throw 'No existe el archivo' }
  New-Item -ItemType Directory -Force -Path $Destination | Out-Null
  $zip = Join-Path $cfg.tempFolder 'extraido.zip'
  if (Test-Path $zip) { Remove-Item $zip -Force }
  $all = [IO.File]::ReadAllBytes($File)
  $n = $all.Length
  $encryptedZip = $false
  $tail = if ($n -ge 78) { Slice-Bytes $all ($n - 78) 78 } else { @() }
  if ($tail.Length -eq 78 -and [Text.Encoding]::ASCII.GetString($tail, 0, 4) -eq 'GHID' -and $tail[4] -eq 1 -and $tail[5] -eq 1) {
    [IO.File]::WriteAllBytes($zip, (Unprotect $all $Password))
  } elseif (($plain = Get-PlainFooter $all) -ne $null) {
    [IO.File]::WriteAllBytes($zip, $plain)
  } elseif (Carve-Zip $all $zip) {
    # Bit 0 del general purpose flag del encabezado local = entrada cifrada.
    $zb = [IO.File]::ReadAllBytes($zip)
    $encryptedZip = ($zb.Length -ge 8 -and (($zb[6] -band 1) -ne 0))
    if ($encryptedZip -and [string]::IsNullOrEmpty($Password)) {
      throw 'El ZIP está cifrado; falta la contraseña'
    }
  } else {
    throw 'No hay datos ocultos en este archivo'
  }
  Test-SafeZipNames $zip
  if ($encryptedZip) {
    $z7 = Find-7z
    if (-not $z7) { throw '7-Zip no encontrado para extraer el ZIP cifrado' }
    & $z7 x "-p$Password" "-o$Destination" -y $zip | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Contraseña incorrecta o ZIP dañado' }
  } else {
    [IO.Compression.ZipFile]::ExtractToDirectory($zip, $Destination, $true)
  }
  [Diagnostics.Process]::Start('explorer.exe', $Destination) | Out-Null
  [Forms.MessageBox]::Show("Extraído en: $Destination", 'HidePic')
}

function Save-Config {
  $cfg | ConvertTo-Json | Set-Content -Path $cfgPath -Encoding UTF8
}

function Protect-AppPassword([string]$Password) {
  $bytes = [Text.Encoding]::UTF8.GetBytes($Password)
  $protected = [Security.Cryptography.ProtectedData]::Protect($bytes, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
  return 'DPAPI:' + [Convert]::ToBase64String($protected)
}

function Unprotect-AppPassword {
  $value = [string]$cfg.password
  if (-not $value.StartsWith('DPAPI:')) { return $null }
  try {
    $bytes = [Convert]::FromBase64String($value.Substring(6))
    $plain = [Security.Cryptography.ProtectedData]::Unprotect($bytes, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    return [Text.Encoding]::UTF8.GetString($plain)
  } catch {
    return $null
  }
}

function Set-AppPassword([string]$Title, [string]$Message) {
  $dlg = [Forms.Form]::new()
  $dlg.Text = $Title
  $dlg.Size = [Drawing.Size]::new(440, 225)
  $dlg.StartPosition = 'CenterScreen'
  $dlg.FormBorderStyle = 'FixedDialog'
  $dlg.MinimizeBox = $false
  $dlg.MaximizeBox = $false

  $msg = [Forms.Label]::new()
  $msg.Text = $Message
  $msg.Location = [Drawing.Point]::new(15, 12)
  $msg.Size = [Drawing.Size]::new(400, 55)
  $dlg.Controls.Add($msg)

  $l1 = [Forms.Label]::new()
  $l1.Text = 'Nueva contraseña:'
  $l1.Location = [Drawing.Point]::new(15, 78)
  $l1.Width = 130
  $dlg.Controls.Add($l1)
  $p1 = [Forms.TextBox]::new()
  $p1.Location = [Drawing.Point]::new(150, 76)
  $p1.Width = 260
  $p1.UseSystemPasswordChar = $true
  $dlg.Controls.Add($p1)

  $l2 = [Forms.Label]::new()
  $l2.Text = 'Repetir contraseña:'
  $l2.Location = [Drawing.Point]::new(15, 112)
  $l2.Width = 130
  $dlg.Controls.Add($l2)
  $p2 = [Forms.TextBox]::new()
  $p2.Location = [Drawing.Point]::new(150, 110)
  $p2.Width = 260
  $p2.UseSystemPasswordChar = $true
  $dlg.Controls.Add($p2)

  $ok = [Forms.Button]::new()
  $ok.Text = 'Aceptar'
  $ok.Location = [Drawing.Point]::new(150, 155)
  $ok.Size = [Drawing.Size]::new(110, 28)
  $dlg.Controls.Add($ok)
  $cancel = [Forms.Button]::new()
  $cancel.Text = 'Cancelar'
  $cancel.Location = [Drawing.Point]::new(280, 155)
  $cancel.Size = [Drawing.Size]::new(110, 28)
  $dlg.Controls.Add($cancel)
  $dlg.AcceptButton = $ok
  $dlg.CancelButton = $cancel

  $ok.Add_Click({
    if ($p1.Text.Length -eq 0) {
      [Forms.MessageBox]::Show('Escribe una contraseña.', $Title, 'OK', 'Warning')
      return
    }
    if ($p1.Text -cne $p2.Text) {
      [Forms.MessageBox]::Show('Las contraseñas no coinciden.', $Title, 'OK', 'Warning')
      return
    }
    $cfg.password = Protect-AppPassword $p1.Text
    Save-Config
    $dlg.DialogResult = [Forms.DialogResult]::OK
    $dlg.Close()
  })
  $cancel.Add_Click({ $dlg.DialogResult = [Forms.DialogResult]::Cancel; $dlg.Close() })

  if ($dlg.ShowDialog() -ne [Forms.DialogResult]::OK) { return $null }
  return $p1.Text
}

$storedPass = Unprotect-AppPassword
if ($null -eq $storedPass) {
  $storedPass = Set-AppPassword 'HidePic — configuración inicial' `
    'Define la contraseña que HidePic usará por defecto al ocultar y extraer. Podrás cambiarla en cualquier momento.'
  if ($null -eq $storedPass) { exit 0 }
}

$w = [Forms.Form]::new()
$w.Text = 'HidePic — ocultar y cifrar archivos en imágenes'
$w.Size = [Drawing.Size]::new(720, 330)
$w.StartPosition = 'CenterScreen'
$w.FormBorderStyle = 'FixedDialog'

function Add-Label($text, $y) {
  $label = [Forms.Label]::new()
  $label.Text = $text
  $label.Location = [Drawing.Point]::new(15, $y + 4)
  $label.Width = 130
  $w.Controls.Add($label)
}

function Add-Text($name, $y, $readOnly, $password) {
  $text = [Forms.TextBox]::new()
  $text.Name = $name
  $text.Location = [Drawing.Point]::new(150, $y)
  $text.Width = 380
  $text.ReadOnly = $readOnly
  $text.UseSystemPasswordChar = $password
  $w.Controls.Add($text)
  return $text
}

function Add-Button($text, $x, $y, $width, $tag) {
  $button = [Forms.Button]::new()
  $button.Text = $text
  $button.Location = [Drawing.Point]::new($x, $y)
  $button.Size = [Drawing.Size]::new($width, 28)
  $button.Tag = $tag
  $w.Controls.Add($button)
  return $button
}

Add-Label 'Imagen:' 15
$txtImg = Add-Text 'img' 15 $true $false
$btnImg = Add-Button '...' 540 15 40 $txtImg

Add-Label 'Archivo:' 53
$txtSrc = Add-Text 'src' 53 $true $false
$btnSrcFolder = Add-Button 'Carpeta' 540 53 80 $txtSrc
$btnSrcFile = Add-Button 'Archivo' 626 53 78 $txtSrc

Add-Label 'Guardar como:' 91
$txtOut = Add-Text 'out' 91 $false $false
$btnOut = Add-Button '...' 540 91 40 $txtOut

Add-Label 'Extraer de:' 129
$txtExt = Add-Text 'ext' 129 $false $false
$btnExt = Add-Button '...' 540 129 40 $txtExt

Add-Label 'Contraseña:' 167
$txtPass = Add-Text 'pass' 167 $false $true
$txtPass.Text = $storedPass
$btnPass = Add-Button 'Cambiar contraseña' 540 167 160 $null

$rbSecure = [Forms.RadioButton]::new()
$rbSecure.Text = 'SEGURO (AES-256 + HMAC)'
$rbSecure.Location = [Drawing.Point]::new(150, 200)
$rbSecure.Width = 230
$rbSecure.Checked = ($cfg.mode -ne 'video')
$rbVideo = [Forms.RadioButton]::new()
$rbVideo.Text = 'VIDEO (ZIP visible en 7-Zip)'
$rbVideo.Location = [Drawing.Point]::new(390, 200)
$rbVideo.Width = 240
$rbVideo.Checked = ($cfg.mode -eq 'video')
$w.Controls.AddRange(@($rbSecure, $rbVideo))

$btnHide = Add-Button 'OCULTAR' 150 240 180 0
$btnExtract = Add-Button 'EXTRAER' 350 240 180 0
$btnHide.Add_Click({
  try {
    if ([string]::IsNullOrWhiteSpace($txtImg.Text) -or [string]::IsNullOrWhiteSpace($txtSrc.Text)) {
      throw 'Selecciona la imagen y el archivo o carpeta'
    }
    if ([string]::IsNullOrWhiteSpace($txtOut.Text)) {
      $folder = Split-Path $txtImg.Text -Parent
      $name = [IO.Path]::GetFileNameWithoutExtension($txtImg.Text)
      $ext = [IO.Path]::GetExtension($txtImg.Text)
      $txtOut.Text = Join-Path $folder ($name + '_final' + $ext)
    }
    Hide-Data $txtImg.Text $txtSrc.Text $txtOut.Text $txtPass.Text $rbVideo.Checked
  } catch {
    [Forms.MessageBox]::Show($_.Exception.Message, 'HidePic — error')
  }
})
$btnExtract.Add_Click({
  try {
    if ([string]::IsNullOrWhiteSpace($txtExt.Text)) { throw 'Selecciona el archivo a extraer' }
    $dir = [Forms.FolderBrowserDialog]::new()
    if ($dir.ShowDialog() -ne 'OK') { return }
    Extract-Data $txtExt.Text $dir.SelectedPath $txtPass.Text
  } catch {
    [Forms.MessageBox]::Show($_.Exception.Message, 'HidePic — error')
  }
})
$btnPass.Add_Click({
  try {
    $updated = Set-AppPassword 'HidePic — cambiar contraseña' `
      'Se usará por defecto en nuevas operaciones. Los archivos ya ocultados conservan su contraseña original: escríbela en el campo Contraseña para abrirlos.'
    if ($null -ne $updated) { $txtPass.Text = $updated }
  } catch {
    [Forms.MessageBox]::Show($_.Exception.Message, 'HidePic — error')
  }
})
$btnImg.Add_Click({
  $d = [Forms.OpenFileDialog]::new()
  $d.Filter = 'Imágenes|*.jpg;*.jpeg;*.png;*.bmp|Todos|*.*'
  if ($d.ShowDialog() -eq 'OK') { $txtImg.Text = $d.FileName }
})
$btnSrcFolder.Add_Click({
  $d = [Forms.FolderBrowserDialog]::new()
  if ($d.ShowDialog() -eq 'OK') { $txtSrc.Text = $d.SelectedPath }
})
$btnSrcFile.Add_Click({
  $d = [Forms.OpenFileDialog]::new()
  $d.Filter = 'Todos|*.*'
  if ($d.ShowDialog() -eq 'OK') { $txtSrc.Text = $d.FileName }
})
$btnOut.Add_Click({
  $d = [Forms.SaveFileDialog]::new()
  $d.Filter = 'Imagen|*.jpg;*.png;*.bmp'
  $d.FileName = 'final.png'
  if ($d.ShowDialog() -eq 'OK') { $txtOut.Text = $d.FileName }
})
$btnExt.Add_Click({
  $d = [Forms.OpenFileDialog]::new()
  $d.Filter = 'Imágenes|*.jpg;*.jpeg;*.png;*.bmp|Todos|*.*'
  if ($d.ShowDialog() -eq 'OK') { $txtExt.Text = $d.FileName }
})

[Forms.Application]::Run($w)
