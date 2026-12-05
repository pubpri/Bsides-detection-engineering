SELECT p.pid, p.path, s.remote_address, s.remote_port, s.state FROM process_open_sockets s JOIN processes p ON s.pid = p.pid WHERE p.name = 'svchost.exe' AND p.path NOT LIKE 'C:\Windows\%';
