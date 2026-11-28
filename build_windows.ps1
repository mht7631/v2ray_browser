# language: PowerShell, file: build_windows.ps1, target: Windows amd64
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot 'native_host')
$env:GOOS = 'windows'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
go build -trimpath -ldflags='-s -w' -o v2ray-native-host.exe .\main.go
Write-Host 'Build completed: native_host\v2ray-native-host.exe' -ForegroundColor Green
