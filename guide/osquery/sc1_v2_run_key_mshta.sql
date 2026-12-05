SELECT name, data FROM registry WHERE path LIKE 'HKEY_USERS\%\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\%' AND data LIKE '%mshta%';
