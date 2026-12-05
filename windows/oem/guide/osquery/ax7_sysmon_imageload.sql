SELECT datetime, eventid, data FROM windows_eventlog WHERE channel = 'Microsoft-Windows-Sysmon/Operational' AND eventid = 7 AND data LIKE '%DeviceSync%' LIMIT 5;
