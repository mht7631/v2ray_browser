# language: PowerShell, file: uninstall.ps1, target: Windows 10/11
$ErrorActionPreference = 'SilentlyContinue'
Remove-Item 'HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.v2ray.browser' -Recurse -Force
$State = Join-Path $env:LOCALAPPDATA 'V2RayBrowser\xray.pid'
if (Test-Path $State) { $pidValue = [int](Get-Content $State -Raw); Stop-Process -Id $pidValue -Force; Remove-Item $State -Force }
Write-Host 'ثبت Native Host حذف شد. افزونه را نیز از chrome://extensions حذف کنید.' -ForegroundColor Green
