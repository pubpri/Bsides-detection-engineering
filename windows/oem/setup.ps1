# =============================================================================
# BsidesLab - Windows staging. Installs tooling and plants all three scenarios
# as real on-disk / in-registry / in-process artifacts. Everything is inert:
# the "payloads" sleep, show a box or beacon to the lab sink. No real malware.
# Runs once at install (SYSTEM). Live processes are re-armed each logon/boot by
# the scheduled tasks registered at the end.
# =============================================================================
$ErrorActionPreference = 'Continue'
$LAB   = 'C:\ProgramData\bsideslab'
$TOOLS = "$LAB\tools"
$USER  = 'analyst'
$UHOME = "C:\Users\$USER"
New-Item -ItemType Directory -Force -Path $TOOLS | Out-Null

function Log($m){ Write-Host "[stage] $m" }

# ---------------------------------------------------------------- 1. tooling
Log 'installing osquery'
$msi = Get-ChildItem "$LAB\installers\osquery*.msi" -EA SilentlyContinue | Select -First 1
if ($msi) { Start-Process msiexec.exe -ArgumentList "/i `"$($msi.FullName)`" /quiet /norestart" -Wait }

Log 'installing Visual C++ runtime (yara64.exe needs VCRUNTIME140.dll)'
$vc = Get-ChildItem "$LAB\installers\vc_redist.x64.exe" -EA SilentlyContinue | Select -First 1
if ($vc) { Start-Process $vc.FullName -ArgumentList '/install','/quiet','/norestart' -Wait }

Log 'extracting yara'
$yz = Get-ChildItem "$LAB\installers\yara*.zip" -EA SilentlyContinue | Select -First 1
if ($yz) { Expand-Archive $yz.FullName -DestinationPath $TOOLS -Force }

Log 'installing sysmon with lab config'
$sz = Get-ChildItem "$LAB\installers\Sysmon*.zip" -EA SilentlyContinue | Select -First 1
if ($sz) {
  Expand-Archive $sz.FullName -DestinationPath "$TOOLS\sysmon" -Force
  $sm = Get-ChildItem "$TOOLS\sysmon\Sysmon64.exe" -EA SilentlyContinue | Select -First 1
  if ($sm) { Start-Process $sm.FullName -ArgumentList "-accepteula -i `"$LAB\sysmon-config.xml`"" -Wait }
}

# ---------------------------------------------------------------- 2. defender off
Log 'disabling Defender real-time protection (lab only)'
Set-MpPreference -DisableRealtimeMonitoring $true -EA SilentlyContinue
Set-MpPreference -DisableScriptScanning $true -EA SilentlyContinue
New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -Force | Out-Null
Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -Name DisableAntiSpyware -Value 1 -EA SilentlyContinue

Add-MpPreference -ExclusionPath 'C:\ProgramData\bsideslab','C:\ProgramData\Microsoft\DeviceSync','C:\inetpub' -EA SilentlyContinue

# ---------------------------------------------------------------- 2b. IIS (ARTEX target)
Log 'installing IIS (dummy portal for the live ARTEX replay)'
Enable-WindowsOptionalFeature -Online -All -NoRestart -FeatureName `
  IIS-WebServerRole,IIS-WebServer,IIS-CommonHttpFeatures,IIS-StaticContent,IIS-DefaultDocument,IIS-HttpLogging `
  -EA SilentlyContinue | Out-Null
New-Item -ItemType Directory -Force -Path 'C:\inetpub\wwwroot\uploads' | Out-Null
'<html><body><h1>Contoso customer portal</h1></body></html>' |
  Set-Content 'C:\inetpub\wwwroot\index.html' -EA SilentlyContinue
New-NetFirewallRule -DisplayName 'BsidesLab HTTP' -Direction Inbound -Protocol TCP -LocalPort 80 `
  -Action Allow -EA SilentlyContinue | Out-Null

# ---------------------------------------------------------------- 3. osquery pack
Log 'deploying osquery pack'
$osqDir = 'C:\Program Files\osquery'
if (Test-Path $osqDir) {
  Copy-Item "$LAB\osquery\bsideslab.conf" "$osqDir\osquery.conf" -Force -EA SilentlyContinue
  "--config_path=$osqDir\osquery.conf`n--allow_unsafe`n--disable_events=false" |
    Set-Content "$osqDir\osquery.flags" -EA SilentlyContinue
  Restart-Service osqueryd -EA SilentlyContinue      # pick up the lab pack
}

# put yara64 and osqueryi on the PATH so the guide's commands stay short
$mp = [Environment]::GetEnvironmentVariable('Path','Machine')
foreach ($d in @($TOOLS, $osqDir)) { if ($mp -notlike "*$d*") { $mp = "$mp;$d" } }
[Environment]::SetEnvironmentVariable('Path', $mp, 'Machine')

# =============================================================================
#  SCENARIO STAGING
# =============================================================================
New-Item -ItemType Directory -Force -Path "$UHOME\Downloads","$UHOME\AppData\Local\Temp",`
  "$UHOME\AppData\Roaming\Microsoft\Excel\XLSTART","C:\inetpub\wwwroot",`
  'C:\ProgramData\Microsoft\DeviceSync','C:\ProgramData\artx5v' -EA SilentlyContinue | Out-Null

# ---- ClickFix + SideCopy user-context artifacts --------------------------
# RunMRU, HKCU Run and the Explorer-parented beacon must live in the analyst
# user's hive, which does not exist yet at SYSTEM install time. A logon task
# runs stage_user.ps1 as that user to plant them (and re-arm the beacon).
Log 'registering user-context staging (HKLM Run, runs as the user at logon)'
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'BsidesLabUserStage' `
  -Value "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$LAB\stage_user.ps1`"" `
  -EA SilentlyContinue

# ---- ARTEX -> BLOODALCHEMY (SRV-WEB-01 role) -------------------------------
Log 'staging ARTEX / BLOODALCHEMY'
# web-shell artifact in the IIS web root
Copy-Item "$LAB\samples\artex\zzartx0000.php" 'C:\inetpub\wwwroot\zzartx0000.php' -Force
Copy-Item "$LAB\samples\artex\zzartx0000.php" 'C:\inetpub\wwwroot\uploads\zzartx0000.php' -Force
# foothold account (disabled)
net user ArtexProbe "Lab!Probe2026" /add 2>$null
net user ArtexProbe /active:no 2>$null
# staging dir artefacts
Copy-Item "$LAB\samples\artex\iis_recon.log" 'C:\ProgramData\artx5v\i21861_recon.txt' -Force -EA SilentlyContinue
# BLOODALCHEMY masquerade: inert svchost.exe + unsigned side-load DLL
Copy-Item "$LAB\payloads\svchost.exe" 'C:\ProgramData\Microsoft\DeviceSync\svchost.exe' -Force
Copy-Item "$LAB\payloads\graphics-hook-filter64.dll" 'C:\ProgramData\Microsoft\DeviceSync\graphics-hook-filter64.dll' -Force
Copy-Item "$LAB\samples\artex\devicesync_config.bin" 'C:\ProgramData\Microsoft\DeviceSync\graphics-hook_config.bin' -Force -EA SilentlyContinue

# =============================================================================
#  LIVE PROCESSES (machine context) - re-armed every boot so the lab is hot
# =============================================================================
Log 'registering BLOODALCHEMY loader startup task'
# Inert svchost sim at startup: loads the unsigned DLL (Sysmon 7) and beacons
# to the sink (Sysmon 3 + socket). The ClickFix beacon is armed by stage_user.ps1.
schtasks /create /tn "BsidesLab\DeviceSync" /tr "C:\ProgramData\Microsoft\DeviceSync\svchost.exe" `
  /sc onstart /ru SYSTEM /rl HIGHEST /f 2>$null
Start-Process 'C:\ProgramData\Microsoft\DeviceSync\svchost.exe' -EA SilentlyContinue

Log 'machine staging complete'
