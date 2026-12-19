$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (!(Test-Path $vswhere)) {
    throw 'Install Visual Studio C++ Build Tools with MSVC x64/x86 tools and a Windows SDK first. See CLOAKLINK.md.'
}
$installation = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$installation) { throw 'Visual Studio C++ x64/x86 build tools were not found.' }
$vcvars = Join-Path $installation 'VC\Auxiliary\Build\vcvars64.bat'
$environment = & $env:ComSpec /d /s /c "`"`"$vcvars`" >nul && set`""
if ($LASTEXITCODE -ne 0) { throw 'Could not initialize the MSVC build environment.' }
foreach ($line in $environment) {
    if ($line -match '^([^=]+)=(.*)$') { Set-Item "Env:$($Matches[1])" $Matches[2] }
}

Push-Location $root
try {
    cargo test --manifest-path src-tauri\Cargo.toml --locked
    if ($LASTEXITCODE -ne 0) { throw 'Rust tests failed.' }
    cargo clippy --manifest-path src-tauri\Cargo.toml --all-targets --locked -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw 'Rust Clippy failed.' }
    bun run tauri build --no-bundle
    if ($LASTEXITCODE -ne 0) { throw 'Release build failed.' }
    & (Join-Path $PSScriptRoot 'package-release.ps1') -Installer
} finally {
    Pop-Location
}
