SELECT path, COUNT(*) AS running FROM processes WHERE name = 'svchost.exe' GROUP BY path;
