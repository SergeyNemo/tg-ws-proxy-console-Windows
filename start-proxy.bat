@echo off
setlocal EnableDelayedExpansion
cd /d "%~dp0."

net session >nul 2>&1
if errorlevel 1 (
    echo Requesting Administrator rights...
    call :elevate
    exit /b
)

chcp 65001 >nul
title TG WS Proxy

if not exist "config\config.json" (
    echo [!] config\config.json not found
    pause
    exit /b 1
)
where python >nul 2>&1
if errorlevel 1 (
    echo [!] python not found in PATH
    pause
    exit /b 1
)

set "ZPID="

if not exist "zapret\bin\winws2.exe" (
    echo [!] zapret not found - starting proxy without it
    goto :run_proxy
)

tasklist /FI "IMAGENAME eq winws2.exe" /NH 2>nul | find /I "winws2.exe" >nul
if not errorlevel 1 (
    echo [i] zapret already running - leaving it as is
    goto :run_proxy
)

if not exist "logs" mkdir "logs"
echo [+] starting zapret...
start "" /b /d "%~dp0zapret" cmd /c "winws-core.bat > ..\logs\zapret.log 2>&1"

for /l %%i in (1,1,20) do (
    if not defined ZPID (
        for /f "tokens=2" %%p in ('tasklist /FI "IMAGENAME eq winws2.exe" /NH 2^>nul ^| find /I "winws2.exe"') do set "ZPID=%%p"
        if not defined ZPID ping -n 2 127.0.0.1 >nul
    )
)
if defined ZPID (
    echo [+] zapret started ^(PID !ZPID!^)
) else (
    echo [!] zapret did not start - continuing without it
    echo     see logs\zapret.log
)

:run_proxy
echo.
python windows.py

echo.
if defined ZPID taskkill /PID !ZPID! /F >nul 2>&1
if defined ZPID echo [i] zapret stopped
echo [i] proxy stopped
pause
endlocal
exit /b

:elevate
set "ELEV=%TEMP%\elevate_tgproxy.vbs"
>"%ELEV%" echo Set UAC = CreateObject("Shell.Application")
>>"%ELEV%" echo UAC.ShellExecute "%~f0", "", "%~dp0.", "runas", 1
cscript //nologo "%ELEV%"
del "%ELEV%" >nul 2>&1
exit /b
