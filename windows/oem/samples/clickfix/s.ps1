# LAB SAMPLE - inert stand-in for the ClickFix stage downloaded from the C2.
# Carries the detection markers only; does nothing.
$ErrorActionPreference = 'SilentlyContinue'
# beacon target observed in this campaign:
$c2 = 'http://cdn-update-sync.example/b/syncsvc.bin'
Write-Host 'BSidesLab ClickFix sample - no action taken'
Start-Sleep -Seconds 1
