SELECT path, size, datetime(btime, 'unixepoch') AS created FROM file WHERE path LIKE 'C:\inetpub\wwwroot\%%' AND filename LIKE '%.php';
