#!/usr/bin/env python3
"""Ubiquiti AirOS admin.cgi mock.

AIROS_MODE:
  vuln       /admin.cgi/sd.css serves the admin page; a multipart POST whose exec field is
             `echo NOCTIS$((a+b))` answers with the computed sum (nothing else is executed)
  patched    admin page served, POST ignored (login redirect page without the sum)
  reflector  honeypot: admin page + the POST body echoed back verbatim (never computed)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AIROS_MODE", "patched")
PAGE = "<html><head><title>Device administration utility</title></head><body>AirOS</body></html>"
EXEC_RE = re.compile(rb'name="exec"\r\n\r\necho NOCTIS\$\(\((\d+)\+(\d+)\)\)\r\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/admin.cgi/sd.css", "/adm.cgi/sd.css"):
            self._send(200, PAGE)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path not in ("/admin.cgi/sd.css", "/adm.cgi/sd.css"):
            return self._send(404, "Not found")
        if MODE == "reflector":
            return self._send(200, PAGE + body.decode("latin-1"))
        m = EXEC_RE.search(body)
        if MODE == "vuln" and m:
            return self._send(200, PAGE + "NOCTIS%d\n" % (int(m.group(1)) + int(m.group(2))))
        self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
