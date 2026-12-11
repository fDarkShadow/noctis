#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# NEXUS_MODE: vuln (DNP status page), patched (404), reflect (echoes the path, no markers),
# honeypot (every path answers with the page markers).
MODE = os.environ.get("NEXUS_MODE", "patched")

PAGE = ("<html><head><title>DNP LAN/WAN Status</title></head><body>"
        "<p>DNP TCP Connection: 0</p><p>Mode: Slave</p></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Server", "Electro Industries/GaugeTech")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if MODE == "vuln" and p == "/diag_dnp_lan_wan.htm":
            return self._send(200, PAGE)
        if MODE == "reflect":
            return self._send(200, "<html>you asked for %s</html>" % p)
        if MODE == "honeypot":
            return self._send(200, PAGE)
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
