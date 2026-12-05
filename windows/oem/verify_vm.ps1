# =============================================================================
# BsidesLab - in-VM self-check. Run inside win-victim after staging to confirm
# every osquery / YARA detection returns evidence. Prints PASS/FAIL per check.
#   powershell -ExecutionPolicy Bypass -File verify_vm.ps1
# =============================================================================
$ErrorActionPreference = 'SilentlyContinue'
$osqi = 'C:\Program Files\osquery\osqueryi.exe'
$yara = (Get-ChildItem 'C:\ProgramData\bsideslab\tools' -Recurse -Filter 'yara64.exe' -EA SilentlyContinue | Select -First 1).FullName
$pass = 0; $fail = 0
function Check($name, $scriptblock) {
  $ok = & $scriptblock
  if ($ok) { Write-Host "  PASS $name"; $script:pass++ }
  else     { Write-Host "  FAIL $name"; $script:fail++ }
}
function OsqRows($sql) {
  $j = & $osqi --json "$sql" 2>$null
  if (-not $j) { return 0 }
  try { return (@($j | ConvertFrom-Json)).Count } catch { return 0 }
}

Write-Host "== osquery detections =="
Check "cf_runmru"              { (OsqRows "SELECT path FROM registry WHERE path LIKE 'HKEY_USERS\%\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU\%' AND data LIKE '%powershell%'") -ge 1 }
Check "cf_hidden_powershell"   { (OsqRows "SELECT p.pid FROM processes p JOIN processes pp ON p.parent=pp.pid WHERE p.name='powershell.exe' AND pp.name='explorer.exe' AND p.cmdline LIKE '%syncsvc.bin%'") -ge 1 }
Check "cf_powershell_socket"   { (OsqRows "SELECT s.pid FROM process_open_sockets s JOIN processes p ON s.pid=p.pid WHERE p.name='powershell.exe' AND s.remote_port IN (80,443)") -ge 1 }
Check "sc_run_key"             { (OsqRows "SELECT name FROM registry WHERE path LIKE 'HKEY_USERS\%\Software\Microsoft\Windows\CurrentVersion\Run\%' AND data LIKE '%mshta%'") -ge 1 }
Check "sc_double_ext_lnk"      { (OsqRows "SELECT path FROM file WHERE path LIKE 'C:\Users\%\Downloads\%.pdf.lnk'") -ge 1 }
Check "sc_xlam_addin"          { (OsqRows "SELECT path FROM file WHERE path LIKE 'C:\Users\%\AppData\Roaming\Microsoft\Excel\XLSTART\%.xlam'") -ge 1 }
Check "ax_webshell_file"       { (OsqRows "SELECT path FROM file WHERE path LIKE 'C:\inetpub\wwwroot\%.php'") -ge 1 }
Check "ax_svchost_badpath"     { (OsqRows "SELECT path FROM processes WHERE name='svchost.exe' AND path NOT LIKE 'C:\Windows\%'") -ge 1 }
Check "ax_masqueraded_binary"  { (OsqRows "SELECT path FROM file WHERE path LIKE 'C:\ProgramData\Microsoft\DeviceSync\%' AND original_filename<>'' AND lower(original_filename)<>lower(filename)") -ge 1 }
Check "ax_unsigned_module"     { (OsqRows "SELECT path FROM authenticode WHERE path LIKE 'C:\ProgramData\Microsoft\DeviceSync\%.dll' AND result<>'trusted'") -ge 1 }
Check "ax_probe_account"       { (OsqRows "SELECT username FROM users WHERE username LIKE '%Probe%'") -ge 1 }
Check "ax_masq_socket"         { (OsqRows "SELECT s.pid FROM process_open_sockets s JOIN processes p ON s.pid=p.pid WHERE p.name='svchost.exe' AND p.path NOT LIKE 'C:\Windows\%'") -ge 1 }

Write-Host "== YARA detections =="
if (-not $yara) { Write-Host "  !! yara64.exe not found under C:\ProgramData\bsideslab\tools (re-run ./delab fetch, then reinstall or update-vm)" }
else {
  $null = & $yara -v 2>&1
  if ($LASTEXITCODE -ne 0) { Write-Host "  !! yara64.exe cannot start (exit $LASTEXITCODE). Most likely the Visual C++ runtime is missing:"
                             Write-Host "     Start-Process C:\ProgramData\bsideslab\vc_redist.x64.exe -ArgumentList '/install','/quiet','/norestart' -Wait" }
}
function YaraHit($rulefile,$target){ if (-not $yara) { return $false }; $o = & $yara -r "$rulefile" "$target" 2>$null; return [bool]$o }
Check "yara_webshell"  { YaraHit 'C:\ProgramData\bsideslab\yara\artex.yar'   'C:\inetpub\wwwroot' }
Check "yara_bloodalch" { YaraHit 'C:\ProgramData\bsideslab\yara\artex.yar'   'C:\ProgramData\Microsoft\DeviceSync' }
Check "yara_sidecopy"  { YaraHit 'C:\ProgramData\bsideslab\yara\sidecopy.yar' "$env:USERPROFILE\Downloads" }

Write-Host ""
Write-Host "RESULT: $pass passed, $fail failed"
if ($fail -gt 0) { exit 1 }
