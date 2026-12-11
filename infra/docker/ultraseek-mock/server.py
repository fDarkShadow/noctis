#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ULTRASEEK_MODE", "patched")
VULN_MODE = MODE == "vuln"
BLANKET = MODE == "blanket"  # honeypot: same error page for every path

ERR = (b"<html><head><title>500 Internal Server Error</title></head><body>"
       b"<h1>Internal Server Error</h1><pre>httpsrvr.py:1033: error: "
       b"cannot open file in directory 'C:\\Program Files\\Ultraseek\\html'"
       b"</pre></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if BLANKET or (VULN_MODE and self.path == "/nul"):
            self._send(500, ERR)
        elif self.path == "/nul":
            self._send(404, "Not found")
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
