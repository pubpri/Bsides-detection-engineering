SELECT p.pid, p.cmdline, pp.name AS parent FROM processes p JOIN processes pp ON p.parent = pp.pid WHERE p.name = 'powershell.exe' AND pp.name = 'explorer.exe' AND p.cmdline LIKE '%hidden%';
