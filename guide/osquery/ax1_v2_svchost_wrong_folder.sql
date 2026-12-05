SELECT pid, name, path FROM processes WHERE name = 'svchost.exe' AND path NOT LIKE 'C:\Windows\System32\%' AND path NOT LIKE 'C:\Windows\SysWOW64\%';
