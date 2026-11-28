# Windows PowerShell 5.1 compatible; paths are resolved relative to this script.
$ErrorActionPreference = 'Stop'

function Stop-Install([string]$Message) {
    Write-Host "ERROR: $Message" -ForegroundColor Red
    exit 1
}

try {
    $ProjectRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
    $ExtensionDir = Join-Path $ProjectRoot 'chrome_extension'
    $ExtensionManifest = Join-Path $ExtensionDir 'manifest.json'
    $ExtensionIdFile = Join-Path $ProjectRoot 'extension_id.txt'
    $NativeDir = Join-Path $ProjectRoot 'native_host'
    $HostExe = Join-Path $NativeDir 'v2ray-native-host.exe'
    $XrayExe = Join-Path $NativeDir 'xray.exe'
    $NativeManifestPath = Join-Path $NativeDir 'com.v2ray.browser.json'
    $RegistryPath = 'HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.v2ray.browser'

    if (-not [Environment]::Is64BitOperatingSystem) {
        Stop-Install 'This package requires 64-bit Windows.'
    }
    if (-not (Test-Path -LiteralPath $ExtensionManifest -PathType Leaf)) {
        Stop-Install "Cannot find chrome_extension\manifest.json under: $ProjectRoot"
    }
    if (-not (Test-Path -LiteralPath $HostExe -PathType Leaf)) {
        Stop-Install "Cannot find native_host\v2ray-native-host.exe under: $ProjectRoot"
    }
    if (-not (Test-Path -LiteralPath $XrayExe -PathType Leaf)) {
        Stop-Install "Cannot find native_host\xray.exe. The current Native Host requires Xray beside its executable."
    }
    if (-not (Test-Path -LiteralPath $ExtensionIdFile -PathType Leaf)) {
        Stop-Install 'extension_id.txt is missing from the project root.'
    }

    try {
        $Extension = Get-Content -LiteralPath $ExtensionManifest -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        Stop-Install "chrome_extension\manifest.json is not valid JSON: $($_.Exception.Message)"
    }
    if ($Extension.manifest_version -ne 3) {
        Stop-Install 'The extension manifest is not Manifest V3.'
    }
    if ([string]::IsNullOrWhiteSpace([string]$Extension.key)) {
        Stop-Install 'The extension manifest has no fixed public key. Native Messaging ID cannot be verified.'
    }

    $ExtensionId = (Get-Content -LiteralPath $ExtensionIdFile -Raw -Encoding ASCII).Trim().ToLowerInvariant()
    if ($ExtensionId -notmatch '^[a-p]{32}$') {
        Stop-Install 'extension_id.txt does not contain a valid Chrome Extension ID.'
    }

    $HostPath = (Resolve-Path -LiteralPath $HostExe).Path
    $NativeManifest = [ordered]@{
        name = 'com.v2ray.browser'
        description = 'V2Ray Browser Switcher Native Messaging Host'
        path = $HostPath
        type = 'stdio'
        allowed_origins = @("chrome-extension://$ExtensionId/")
    }
    $Json = $NativeManifest | ConvertTo-Json -Depth 5
    [System.IO.File]::WriteAllText(
        $NativeManifestPath,
        $Json,
        (New-Object System.Text.UTF8Encoding($false))
    )

    New-Item -Path $RegistryPath -Force | Out-Null
    Set-Item -Path $RegistryPath -Value $NativeManifestPath

    $RegisteredPath = (Get-Item -LiteralPath $RegistryPath).GetValue('')
    if ($RegisteredPath -ne $NativeManifestPath) {
        Stop-Install 'Windows Registry verification failed.'
    }
    $Check = Get-Content -LiteralPath $RegisteredPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if (-not (Test-Path -LiteralPath $Check.path -PathType Leaf)) {
        Stop-Install 'The registered Native Host executable path is invalid.'
    }
    if ($Check.allowed_origins -notcontains "chrome-extension://$ExtensionId/") {
        Stop-Install 'The registered Extension ID does not match extension_id.txt.'
    }

    Write-Host ''
    Write-Host 'Native Messaging Host installed and verified.' -ForegroundColor Green
    Write-Host 'Project location:' -ForegroundColor Cyan
    Write-Host "  $ProjectRoot"
    Write-Host ''
    Write-Host 'Now load this folder manually in Chrome:' -ForegroundColor Cyan
    Write-Host "  $ExtensionDir" -ForegroundColor Yellow
    Write-Host ''
    Write-Host 'Chrome steps: chrome://extensions -> Developer mode -> Load unpacked -> select the folder above.'
    Write-Host 'After moving the project to another folder, run install.bat again.'
    if (Test-Path -LiteralPath (Join-Path $NativeDir 'sing-box.exe') -PathType Leaf) {
        Write-Host 'Optional sing-box engine: found.' -ForegroundColor Green
    } else {
        Write-Host 'Optional sing-box engine: not found. Xray-supported profiles remain available.' -ForegroundColor Yellow
    }
    Write-Host ''
    Write-Host 'No Chrome extension files were modified or loaded.' -ForegroundColor DarkGray
} catch {
    Write-Host "Installation failed: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
