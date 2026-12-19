$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$tools = Join-Path $root 'tools'
New-Item -ItemType Directory -Force $tools | Out-Null
$temp = Join-Path ([IO.Path]::GetTempPath()) ('cloaklink-tools-' + [guid]::NewGuid())
New-Item -ItemType Directory $temp | Out-Null
try {
    $archive = Join-Path $temp 'sing-box.zip'
    $url = 'https://github.com/SagerNet/sing-box/releases/download/v1.12.12/sing-box-1.12.12-windows-amd64.zip'
    Invoke-WebRequest $url -OutFile $archive -TimeoutSec 300
    $expected = '352c69526b76cd199539c0e02b4042d1acc109cde3a0a671a40af4e24290faa4'
    if ((Get-FileHash $archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) {
        throw 'sing-box archive checksum mismatch. Nothing will be installed.'
    }
    Expand-Archive $archive (Join-Path $temp 'unpacked')
    Copy-Item (Join-Path $temp 'unpacked\sing-box-1.12.12-windows-amd64\sing-box.exe') $tools -Force
    $cloak = Join-Path $root 'ck-client-windows-amd64-v2.12.0.exe'
    if (!(Test-Path $cloak)) { throw 'Place the official Cloak v2.12.0 Windows amd64 client in the project root first.' }
    Copy-Item $cloak (Join-Path $tools 'ck-client.exe') -Force
    $wintun = Join-Path $env:ProgramFiles 'AmneziaVPN\wintun.dll'
    if (!(Test-Path $wintun)) { throw 'Install AmneziaVPN or place the official x64 wintun.dll in tools.' }
    Copy-Item $wintun $tools -Force
    Write-Host 'Local tools prepared. OpenVPN Community and Git for Windows must also be installed.'
} finally {
    Remove-Item $temp -Recurse -Force
}
