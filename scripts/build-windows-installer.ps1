param(
    [string]$Bundles = "nsis,msi"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $RepoRoot

$hostLine = (rustc -vV | Select-String "^host:").ToString().Trim()
if (-not $hostLine) {
    throw "Unable to detect Rust host triple via rustc -vV"
}
$Triple = $hostLine.Replace("host:", "").Trim()
Write-Host "Building Keyhaven Windows installers for $Triple (bundles: $Bundles)..."

pnpm --filter @keyhaven/desktop build
if ($LASTEXITCODE -ne 0) { throw "Desktop frontend build failed with exit code $LASTEXITCODE" }

cargo build --release --locked -p kh_cli -p kh_native_host
if ($LASTEXITCODE -ne 0) { throw "Sidecar release build failed with exit code $LASTEXITCODE" }

node scripts/build-mcp-sea.mjs
if ($LASTEXITCODE -ne 0) { throw "keyhaven-mcp SEA build failed with exit code $LASTEXITCODE" }

$BinariesDir = Join-Path $RepoRoot "apps\desktop\src-tauri\binaries"
New-Item -ItemType Directory -Force -Path $BinariesDir | Out-Null
Copy-Item (Join-Path $RepoRoot "target\release\kh.exe") (Join-Path $BinariesDir "kh-$Triple.exe") -Force
Copy-Item (Join-Path $RepoRoot "target\release\kh-native-host.exe") (Join-Path $BinariesDir "kh-native-host-$Triple.exe") -Force
Copy-Item (Join-Path $RepoRoot "target\release\keyhaven-mcp.exe") (Join-Path $BinariesDir "keyhaven-mcp-$Triple.exe") -Force

$TauriDir = Join-Path $RepoRoot "apps\desktop\src-tauri"
Push-Location $TauriDir
try {
    npx --yes "@tauri-apps/cli@2" build --config "tauri.windows.bundle.json" --bundles $Bundles
    if ($LASTEXITCODE -ne 0) { throw "Tauri bundle build failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}

Write-Host "`n=== Release Binary SHA-256 Digests ==="
foreach ($exe in @("Keyhaven.exe", "kh.exe", "kh-native-host.exe", "keyhaven-mcp.exe")) {
    $path = Join-Path $RepoRoot "target\release\$exe"
    if (Test-Path $path) {
        $item = Get-Item $path
        $hash = (Get-FileHash -Algorithm SHA256 $path).Hash.ToLowerInvariant()
        Write-Host "$exe : $hash ($($item.Length) bytes, $path)"
    }
}

Write-Host "`n=== Generated Installers ==="
Get-ChildItem (Join-Path $RepoRoot "target\release\bundle") -Recurse -File -Include *.exe,*.msi -ErrorAction SilentlyContinue |
    ForEach-Object { Write-Host "$($_.FullName) ($($_.Length) bytes)" }
