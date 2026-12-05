SELECT p.pid, p.name, s.remote_address, s.remote_port, s.state FROM process_open_sockets s JOIN processes p ON s.pid = p.pid WHERE p.name = 'powershell.exe' AND s.remote_port IN (80, 443);
