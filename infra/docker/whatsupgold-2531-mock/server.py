#!/usr/bin/env python3
"""Ipswitch WhatsUp Professional 2006 console mock (CVE-2006-2531).

Vuln: /NmConsole/Default.asp redirects anonymous clients to Login.asp, but a
request with `User-Agent: Ipswitch/1.0` and `User-Application: NmConsole` gets
the console page. Patched: the headers are ignored (always redirected).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("WUP_MODE", "patched") == "vuln"

CONSOLE = ("<html><head><title>Group Device List for All Devices</title></head>"
           "<body>WhatsUp Professional console</body></html>")
LOGIN = "<html><head><title>WhatsUp Login</title></head><body>Log in</body></html>"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "Ipswitch"
    sys_version = ""

    def log_message(self, *args): pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/NmConsole/Default.asp":
            spoof = (self.headers.get("User-Agent") == "Ipswitch/1.0"
                     and self.headers.get("User-Application") == "NmConsole")
            if VULN_MODE and spoof:
                self._send(200, CONSOLE)
            else:
                self._send(302, "", {"Location": "/NmConsole/Login.asp"})
        elif path == "/NmConsole/Login.asp":
            self._send(200, LOGIN)
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
