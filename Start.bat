@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title File Triage Analyzer
set "PORT=8686"
set "APP_URL=http://localhost:%PORT%"

echo.
echo  File Triage Analyzer
echo  Browser-only static analysis
echo.
echo  Starting a local static server at %APP_URL%
echo  No Python libraries will be installed.
echo.

if not defined SFA_NO_BROWSER start "" /b powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%CD%\open-browser.ps1" "%APP_URL%"

where py >nul 2>nul
if not errorlevel 1 (
  py -3 --version >nul 2>nul
  if not errorlevel 1 (
    echo Using Python only as a static file server.
    py -3 -m http.server %PORT% --bind 127.0.0.1
    goto :stopped
  )
)

where python >nul 2>nul
if not errorlevel 1 (
  python --version 2>nul | findstr /b /c:"Python 3" >nul
  if not errorlevel 1 (
    echo Using Python only as a static file server.
    python -m http.server %PORT% --bind 127.0.0.1
    goto :stopped
  )
)

where node >nul 2>nul
if not errorlevel 1 (
  echo Python 3 was not found. Using the dependency-free Node.js static server.
  set "SFA_STATIC_PORT=%PORT%"
  node server.js
  goto :stopped
)

echo ERROR: No local static-server runtime was found.
echo Install Python 3 or Node.js, then run Start.bat again.
pause
exit /b 1

:stopped
echo.
echo The local server has stopped.
pause
endlocal
