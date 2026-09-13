$ErrorActionPreference = 'Stop'

$forbiddenPackages = @(
    'attohttpc',
    'curl',
    'curl-sys',
    'hyper',
    'hyper-util',
    'isahc',
    'reqwest',
    'surf',
    'tokio-tungstenite',
    'tungstenite',
    'ureq',
    'webbrowser'
)

$metadataJson = cargo metadata --format-version 1 --locked --offline
if ($LASTEXITCODE -ne 0) {
    throw 'cargo metadata failed.'
}

$metadata = $metadataJson | ConvertFrom-Json
$found = @(
    $metadata.packages |
        Where-Object { $forbiddenPackages -contains $_.name } |
        Select-Object -ExpandProperty name -Unique |
        Sort-Object
)

if ($found.Count -gt 0) {
    Write-Error "Forbidden networking or URL-launch dependencies found: $($found -join ', ')"
    exit 1
}

Write-Output "Core workspace dependency check passed: $($metadata.packages.Count) package(s), no forbidden package names."

$uiSourceFiles = Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..\desktop\mmp-ui') -Recurse -File |
    Where-Object { $_.Extension -in @('.rs', '.slint', '.toml') }
$forbiddenUiSource = $uiSourceFiles | Select-String -Pattern 'Platform\.open-url|webbrowser::|https?://'
if ($forbiddenUiSource) {
    Write-Error 'Formal UI source contains a URL-launch call or remote URL.'
    exit 1
}

$patchedBackend = Join-Path $PSScriptRoot '..\vendor\i-slint-backend-winit\lib.rs'
if (-not (Select-String -LiteralPath $patchedBackend -SimpleMatch 'URL opening is disabled in the CipherNest offline build' -Quiet)) {
    Write-Error 'The fail-closed Slint URL-opening patch is missing.'
    exit 1
}

Write-Output 'Formal UI source and patched backend URL-opening checks passed.'
