# BsidesLab - osquery steps (Part 1 of the guide).
# Run each line in PowerShell (as Administrator) on the Windows VM. Copy ONE line at a time.

# Step 1.1  Too wide: every PowerShell
osqueryi --line "SELECT pid, name, cmdline FROM processes WHERE name = 'powershell.exe';"

# Step 1.2  ClickFix: hidden PowerShell started by Explorer
osqueryi --line "SELECT p.pid, pp.name AS parent, p.cmdline FROM processes p JOIN processes pp ON p.parent = pp.pid WHERE p.name = 'powershell.exe' AND pp.name = 'explorer.exe' AND p.cmdline LIKE '%hidden%';"

# Step 1.3  ClickFix: the beacon's network connection
osqueryi --line "SELECT p.pid, s.remote_address, s.remote_port, s.state FROM process_open_sockets s JOIN processes p ON s.pid = p.pid WHERE p.name = 'powershell.exe' AND s.remote_port = 80;"

# Step 1.4  ClickFix: the command the victim pasted (RunMRU)
osqueryi --line "SELECT name, data FROM registry WHERE path LIKE 'HKEY_USERS\%\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU\%';"

# Step 1.5  SideCopy: Run-key autostart that calls mshta
osqueryi --line "SELECT name, data FROM registry WHERE path LIKE 'HKEY_USERS\%\Software\Microsoft\Windows\CurrentVersion\Run\%' AND data LIKE '%mshta%';"

# Step 1.6  SideCopy: the fake PDF in Downloads
osqueryi --line "SELECT path, size FROM file WHERE path LIKE 'C:\Users\%\Downloads\%.pdf.%';"

# Step 1.7  APT36: Excel add-in in XLSTART
osqueryi --line "SELECT path, size FROM file WHERE path LIKE 'C:\Users\%\AppData\Roaming\Microsoft\Excel\XLSTART\%';"

# Step 1.8  BLOODALCHEMY: svchost.exe outside System32
osqueryi --line "SELECT pid, path FROM processes WHERE name = 'svchost.exe' AND path NOT LIKE 'C:\Windows\System32\%';"

# Step 1.9  BLOODALCHEMY: its real name (masquerade)
osqueryi --line "SELECT filename, original_filename FROM file WHERE path = 'C:\ProgramData\Microsoft\DeviceSync\svchost.exe';"

# Step 1.10  BLOODALCHEMY: no signature
osqueryi --line "SELECT path, result FROM authenticode WHERE path LIKE 'C:\ProgramData\Microsoft\DeviceSync\%';"

# Step 1.11  BLOODALCHEMY: C2 connection
osqueryi --line "SELECT p.pid, s.remote_address, s.remote_port, s.state FROM process_open_sockets s JOIN processes p ON s.pid = p.pid WHERE p.path LIKE 'C:\ProgramData\%';"

# Step 1.12  ARTEX: the foothold user
osqueryi --line "SELECT username, description FROM users WHERE username = 'ArtexProbe';"

# Step 1.13  ARTEX: the web shell
osqueryi --line "SELECT path, size FROM file WHERE path LIKE 'C:\inetpub\wwwroot\%%' AND filename LIKE '%.php';"
