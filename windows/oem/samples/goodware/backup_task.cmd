@echo off
REM Legitimate nightly admin task - should NOT be flagged
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Scripts\backup.ps1
