@echo off
setlocal
set "PROJECT_ROOT=%~dp0"
echo.
echo V2Ray Browser Switcher - Install
 echo --------------------------------
echo.
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%PROJECT_ROOT%installer\install.ps1"
set "RESULT=%ERRORLEVEL%"
echo.
if not "%RESULT%"=="0" (
  echo Installation failed. Read the error above.
) else (
  echo Installation completed.
)
echo.
pause
exit /b %RESULT%
