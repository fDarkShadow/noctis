#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# WISER_MODE: vuln (backup served without login), patched (login required), nobanner (backup served, not Wiser)
MODE = os.environ.get("WISER_MODE", "patched")
LOGIN = "<html><head><title>x</title></head><body><span>SIP Server</span></body></html>"
BACKUP = b"PK\x03\x04 backup/radius.sql backup/openser.sql"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/voip/sipserver/login/":
            return self._send(200, "<html><body>Welcome</body></html>" if MODE == "nobanner" else LOGIN)
        if p == "/voip/sipserver/class/baixarBackup.php":
            if MODE in ("vuln", "nobanner"):
                return self._send(200, BACKUP, {"Content-Description": "File Transfer"})
            return self._send(302, "", {"Location": "/voip/sipserver/login/"})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
