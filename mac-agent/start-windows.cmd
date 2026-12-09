@echo off
rem Double-click this file to start the MacLink agent on Windows.
rem First run: installs Electron and builds bin\input-helper.exe. Later runs just start the app.
setlocal
cd /d "%~dp0"
title MacLink agent

where node >nul 2>nul
if errorlevel 1 (
  echo Node.js is not installed. Install the LTS version from https://nodejs.org, then run this again.
  pause
  exit /b 1
)

if not exist "node_modules\electron" (
  echo First run: installing MacLink. This takes a minute or two...
  call npm.cmd install
  if errorlevel 1 (
    echo.
    echo npm install failed. Copy the messages above and send them for help.
    pause
    exit /b 1
  )
)

rem npm install can finish without Electron's own download (network/antivirus); retry it here.
if not exist "node_modules\electron\dist\electron.exe" (
  echo Downloading Electron, the app MacLink runs in...
  node node_modules\electron\install.js
)
if not exist "node_modules\electron\dist\electron.exe" (
  echo.
  echo Electron could not be downloaded. Something may be blocking downloads from github.com
  echo ^(antivirus, or a school/work network^). Copy the messages above and send them for help.
  pause
  exit /b 1
)

if not exist "bin\input-helper.exe" (
  echo Building the mouse/keyboard helper...
  call npm.cmd run build-helper
)

echo Starting MacLink. Look for the dot in the system tray (bottom-right, maybe under the ^^ arrow).
start "" "node_modules\electron\dist\electron.exe" .
echo This window closes in a few seconds; MacLink keeps running in the tray.
timeout /t 5 >nul
endlocal
