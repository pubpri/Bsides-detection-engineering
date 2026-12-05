SELECT path, matches FROM yara WHERE path LIKE 'C:\inetpub\wwwroot\%%' AND sig_group = 'bsideslab' AND count > 0;
