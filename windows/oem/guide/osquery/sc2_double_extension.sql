SELECT path, size FROM file WHERE path LIKE 'C:\Users\%\Downloads\%' AND (filename LIKE '%.pdf.lnk' OR filename LIKE '%.pdf.zip');
