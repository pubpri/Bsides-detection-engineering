@echo off
REM ===================================================================
REM BsidesLab - Windows 10 OEM install hook (runs at end of setup, SYSTEM)
REM Installs the tooling, then stages all three scenarios. See setup.ps1.
REM ===================================================================
set LAB=C:\ProgramData\bsideslab
mkdir "%LAB%" 2>nul
copy /y "C:\OEM\*.*" "%LAB%\" >nul 2>&1
xcopy /e /i /y "C:\OEM\installers" "%LAB%\installers" >nul 2>&1
xcopy /e /i /y "C:\OEM\yara"       "%LAB%\yara"       >nul 2>&1
xcopy /e /i /y "C:\OEM\osquery"    "%LAB%\osquery"    >nul 2>&1
xcopy /e /i /y "C:\OEM\samples"    "%LAB%\samples"    >nul 2>&1
xcopy /e /i /y "C:\OEM\payloads"   "%LAB%\payloads"   >nul 2>&1
xcopy /e /i /y "C:\OEM\guide"      "%LAB%\guide"      >nul 2>&1

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\OEM\setup.ps1" > "%LAB%\setup.log" 2>&1
exit /b 0
