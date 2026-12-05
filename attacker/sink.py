#!/usr/bin/env python3
"""Inert web + C2 sink for the BsidesLab detection lab.

- HTTP on :80  serves harmless files on the real campaign URL paths.
- HTTPS on :443 same, with a self-signed cert (so TLS SNI is on the wire).
- :8080 answers HTTP CONNECT so the masqueraded svchost beacon completes.

Every response is a short text/decoy body. Nothing executable is served, and
nothing the victim sends is acted on; the point is only to make the traffic
exist so the sensors have something to alert on.
"""
import http.server, socketserver, ssl, threading, os, subprocess, socket

WWW = "/opt/replay/www"

class Handler(http.server.BaseHTTPRequestHandler):
    # HTTP/1.1 keep-alive: the victim's beacon and the BLOODALCHEMY stub keep
    # their connection open, so osquery's process_open_sockets can see it.
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def _serve(self):
        path = self.path.split("?", 1)[0]
        # map any .ps1/.hta/.php/.bin/.dll to an inert stub body
        body = b"BSidesLab inert sink - no payload served\n"
        local = os.path.join(WWW, path.lstrip("/"))
        if os.path.isfile(local):
            body = open(local, "rb").read()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
    do_GET = _serve
    do_POST = _serve
    do_HEAD = _serve
    def do_CONNECT(self):
        # Complete the tunnel so the beacon flow is established, then close.
        self.send_response(200, "Connection Established")
        self.end_headers()

def serve_http(port, tls=False):
    httpd = socketserver.ThreadingTCPServer(("0.0.0.0", port), Handler)
    httpd.allow_reuse_address = True
    if tls:
        cert, key = "/tmp/sink.crt", "/tmp/sink.key"
        if not os.path.exists(cert):
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                            "-keyout", key, "-out", cert, "-days", "7", "-nodes",
                            "-subj", "/CN=sink.bsideslab"], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()

if __name__ == "__main__":
    os.makedirs(WWW, exist_ok=True)
    for port, tls in ((80, False), (443, True), (8080, False)):
        threading.Thread(target=serve_http, args=(port, tls), daemon=True).start()
    print("[sink] listening on 80/443/8080")
    threading.Event().wait()
