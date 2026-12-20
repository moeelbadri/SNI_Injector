param([switch]$Race)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$engine = Join-Path $root 'engine'
$pin = Get-Content (Join-Path $engine 'upstream.json') -Raw | ConvertFrom-Json
$temp = Join-Path $root ('.amp\in\engine-build-' + [guid]::NewGuid())
$source = Join-Path $temp 'source'
$output = Join-Path $root 'tools\cloaklink-engine-spike'
$saved = @{}
foreach ($name in @('CGO_ENABLED','GOTOOLCHAIN','GOOS','GOARCH','GOWORK','GOFLAGS','GOTMPDIR','GOCACHE','TEMP','TMP')) { $saved[$name] = [Environment]::GetEnvironmentVariable($name) }
New-Item -ItemType Directory -Force $source | Out-Null
try {
    $env:GOTOOLCHAIN = $pin.go
    $env:GOOS = 'windows'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'; $env:GOWORK = 'off'; $env:GOFLAGS = ''
    # Keep large compiler scratch/cache files off the Windows system drive.
    $env:GOTMPDIR = Join-Path $temp 'tmp'; $env:GOCACHE = Join-Path $temp 'cache'
    $env:TEMP = $env:GOTMPDIR; $env:TMP = $env:GOTMPDIR
    New-Item -ItemType Directory -Force $env:GOTMPDIR, $env:GOCACHE | Out-Null
    git -C $source init -q
    if ($LASTEXITCODE -ne 0) { throw 'Could not create isolated engine checkout.' }
    git -C $source -c core.autocrlf=false fetch -q --depth 1 $pin.repository $pin.commit
    if ($LASTEXITCODE -ne 0) { throw 'Could not fetch pinned engine source.' }
    git -C $source -c core.autocrlf=false -c core.longpaths=true checkout -q --detach FETCH_HEAD
    if ($LASTEXITCODE -ne 0 -or (git -C $source rev-parse HEAD) -ne $pin.commit) { throw 'Engine source revision mismatch.' }
    git -C $source apply --check (Join-Path $engine 'integration.patch')
    if ($LASTEXITCODE -ne 0) { throw 'Engine patch does not match pinned source.' }
    git -C $source apply (Join-Path $engine 'integration.patch')
    if ($LASTEXITCODE -ne 0) { throw 'Could not apply engine integration patch.' }
    Copy-Item (Join-Path $engine 'overlay\*') $source -Recurse -Force
    Push-Location $source
    try {
        go test -mod=readonly -tags $pin.tags ./route/rule ./common/process ./experimental/clashapi -run CloakLink -count=1 -timeout=90s
        if ($LASTEXITCODE -ne 0) { throw 'Engine contract tests failed.' }
        if ($Race) {
            $env:CGO_ENABLED = '1'
            go test -mod=readonly -race -tags $pin.tags ./route/rule ./common/process ./experimental/clashapi -run CloakLink -count=1 -timeout=120s
            if ($LASTEXITCODE -ne 0) { throw 'Engine race tests failed (Windows requires a supported C compiler).' }
            $env:CGO_ENABLED = '0'
        }
        $binary = Join-Path $temp 'cloaklink-engine.exe'
        go build -mod=readonly -trimpath -buildvcs=false -tags $pin.tags -ldflags "-s -w -buildid= -X github.com/sagernet/sing-box/constant.Version=$($pin.version)" -o $binary ./cmd/sing-box
        if ($LASTEXITCODE -ne 0) { throw 'Engine build failed.' }
    } finally { Pop-Location }
    python (Join-Path $engine 'test_spike.py') --engine $binary
    if ($LASTEXITCODE -ne 0) { throw 'Engine live API/routing checks failed.' }
    New-Item -ItemType Directory -Force $output | Out-Null
    Copy-Item $binary (Join-Path $output 'cloaklink-engine.exe') -Force
    Copy-Item (Join-Path $source 'LICENSE') (Join-Path $output 'LICENSE.sing-box.txt') -Force
    Copy-Item (Join-Path $engine 'README.md') (Join-Path $output 'README.md') -Force
    # Keep the corresponding patched source beside the experimental binary.
    Copy-Item (Join-Path $engine 'README.md') (Join-Path $source 'CLOAKLINK-SPIKE.md')
    Copy-Item (Join-Path $engine 'test_spike.py') (Join-Path $source 'cloaklink_test_spike.py')
    Copy-Item (Join-Path $engine 'upstream.json') (Join-Path $source 'cloaklink-upstream.json')
    $archive = Join-Path $output 'corresponding-source.zip'
    $items = Get-ChildItem $source -Force | Where-Object Name -ne '.git' | Select-Object -ExpandProperty FullName
    Compress-Archive -Path $items -DestinationPath $archive -Force
    @{
        upstream = $pin.commit; version = $pin.version; toolchain = (& go version); tags = $pin.tags
        binarySha256 = (Get-FileHash (Join-Path $output 'cloaklink-engine.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
        patchSha256 = (Get-FileHash (Join-Path $engine 'integration.patch') -Algorithm SHA256).Hash.ToLowerInvariant()
        sourceSha256 = (Get-FileHash $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    } | ConvertTo-Json | Set-Content (Join-Path $output 'build.json') -Encoding utf8
    Write-Host "Verified live-policy engine: $output (used for PC capture in VPN mode and as the capture-free LAN proxy engine in Proxy mode; official sing-box serves optional VPN-mode LAN proxies)."
} finally {
    foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
    Remove-Item $temp -Recurse -Force
}
