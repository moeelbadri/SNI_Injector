param([switch]$Installer)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$release = Join-Path $root 'src-tauri\target\release'
$openvpn = Join-Path $env:ProgramFiles 'OpenVPN\bin'
$git = Join-Path $env:ProgramFiles 'Git'
$engine = Join-Path $root 'tools\cloaklink-engine-spike'
$manifest = Get-Content (Join-Path $engine 'build.json') -Raw | ConvertFrom-Json
$pin = Get-Content (Join-Path $root 'engine\upstream.json') -Raw | ConvertFrom-Json
if ($manifest.upstream -ne $pin.commit -or $manifest.version -ne $pin.version -or $manifest.tags -ne $pin.tags -or
    (Get-FileHash (Join-Path $engine 'cloaklink-engine.exe') -Algorithm SHA256).Hash -ne $manifest.binarySha256 -or
    (Get-FileHash (Join-Path $engine 'corresponding-source.zip') -Algorithm SHA256).Hash -ne $manifest.sourceSha256 -or
    (Get-FileHash (Join-Path $root 'engine\integration.patch') -Algorithm SHA256).Hash -ne $manifest.patchSha256) {
    throw 'Live-policy engine artifacts do not match their manifest/pin. Run scripts\build-engine-spike.ps1 first.'
}
$stageName = 'package-' + [guid]::NewGuid()
$temp = Join-Path $root "src-tauri\target\$stageName"
$package = Join-Path $temp 'CloakLink'
$tools = Join-Path $package 'tools'
$licenses = Join-Path $package 'licenses'
New-Item -ItemType Directory -Force $tools, $licenses | Out-Null
try {
    Copy-Item (Join-Path $release 'cloaklink.exe') (Join-Path $package 'CloakLink.exe')
    # The supported MSVC build links the WebView2 loader statically.
    Copy-Item (Join-Path $root 'CLOAKLINK.md') $package
    foreach ($name in @('ck-client.exe', 'sing-box.exe', 'wintun.dll')) {
        Copy-Item (Join-Path $root "tools\$name") $tools
    }
    Copy-Item (Join-Path $engine 'cloaklink-engine.exe') $tools
    $engineSource = Join-Path $licenses 'cloaklink-engine'
    New-Item -ItemType Directory -Force $engineSource | Out-Null
    foreach ($name in @('build.json', 'corresponding-source.zip', 'LICENSE.sing-box.txt')) {
        Copy-Item (Join-Path $engine $name) $engineSource
    }
    Copy-Item (Join-Path $root 'engine\README.md') $engineSource
    Copy-Item (Join-Path $root 'engine\COPYING.sing-box') $engineSource
    # OpenVPN's complete non-system import chain; no installed service or TAP driver is needed.
    foreach ($name in @('openvpn.exe', 'libcrypto-3-x64.dll', 'libssl-3-x64.dll', 'libpkcs11-helper-1.dll', 'vcruntime140.dll')) {
        Copy-Item (Join-Path $openvpn $name) $tools
    }
    # Profile generation uses Git's OpenSSL build, with its separate MSYS DLL names.
    foreach ($name in @('openssl.exe', 'msys-crypto-3.dll', 'msys-ssl-3.dll', 'msys-2.0.dll')) {
        Copy-Item (Join-Path $git "usr\bin\$name") $tools
    }
    Copy-Item (Join-Path $env:ProgramFiles 'OpenVPN\license.txt') (Join-Path $licenses 'OpenVPN.txt')
    Copy-Item (Join-Path $git 'LICENSE.txt') (Join-Path $licenses 'Git-for-Windows.txt')
    Copy-Item (Join-Path $git 'usr\share\licenses\libopenssl\LICENSE.txt') (Join-Path $licenses 'OpenSSL.txt')
    Copy-Item (Join-Path $root 'LICENSE') (Join-Path $licenses 'CloakLink.txt')

    # Run the packaged executables with only Windows on PATH, not the installed runtimes.
    $savedPath = $env:PATH
    try {
        $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
        & (Join-Path $tools 'cloaklink-engine.exe') version
        if ($LASTEXITCODE -ne 0) { throw 'Packaged live-policy engine could not start.' }
        & (Join-Path $tools 'openvpn.exe') --version
        if ($LASTEXITCODE -ne 0) { throw 'Packaged OpenVPN could not start.' }
        $key = Join-Path $temp 'probe.key'
        $csr = Join-Path $temp 'probe.csr'
        & (Join-Path $tools 'openssl.exe') genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out $key
        if ($LASTEXITCODE -ne 0) { throw 'Packaged OpenSSL could not generate a key.' }
        '' | & (Join-Path $tools 'openssl.exe') req -config - -new -sha256 -key $key -subj /CN=portable-probe -out $csr
        if ($LASTEXITCODE -ne 0) { throw 'Packaged OpenSSL could not generate a CSR.' }
        '' | & (Join-Path $tools 'openssl.exe') req -config - -verify -in $csr -noout
        if ($LASTEXITCODE -ne 0) { throw 'Packaged OpenSSL CSR verification failed.' }
    } finally {
        $env:PATH = $savedPath
    }
    $out = Join-Path $root 'out'
    New-Item -ItemType Directory -Force $out | Out-Null
    $archive = Join-Path $out 'CloakLink-portable.zip'
    Compress-Archive -Path $package -DestinationPath $archive -CompressionLevel Optimal -Force
    Write-Host ("Created {0} ({1:N2} MiB). Extract the entire CloakLink folder before running." -f $archive, ((Get-Item $archive).Length / 1MB))
    if ($Installer) {
        # Include the same checked runtime and corresponding engine source, never user data/build caches.
        $resources = @{}
        # Tauri normalizes away drive letters in resource paths; use paths relative to src-tauri.
        $resources["target/$stageName/CloakLink/tools/"] = 'tools/'
        $resources["target/$stageName/CloakLink/licenses/"] = 'licenses/'
        $resources["target/$stageName/CloakLink/CLOAKLINK.md"] = 'CLOAKLINK.md'
        $config = Join-Path $temp 'installer.json'
        $json = @{ bundle = @{ active = $true; resources = $resources } } | ConvertTo-Json -Depth 5
        [IO.File]::WriteAllText($config, $json, [Text.UTF8Encoding]::new($false))
        Push-Location $root
        try {
            # Manual setup upgrades need no updater metadata; keep both packages' EXE identical.
            bun run tauri bundle --bundles nsis --config $config --ci --no-binary-patching
            if ($LASTEXITCODE -ne 0) { throw 'NSIS installer packaging failed.' }
        } finally {
            Pop-Location
        }
        $version = (Get-Content (Join-Path $root 'src-tauri\tauri.conf.json') -Raw | ConvertFrom-Json).version
        $setup = Join-Path $release "bundle\nsis\CloakLink_${version}_x64-setup.exe"
        if (!(Test-Path $setup)) { throw "Installer output not found: $setup" }
        Copy-Item $setup (Join-Path $out 'CloakLink-setup.exe') -Force
        Write-Host "Created $(Join-Path $out 'CloakLink-setup.exe')"
    }
} finally {
    Remove-Item $temp -Recurse -Force
}
