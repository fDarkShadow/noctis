#!/usr/bin/env python3
"""IP camera / IP video server mock (HTTP Basic, Server: httpd). IPCAM_MODE: vuln (3sadmin/27988303 and root/root are
accepted), patched (every login refused), acceptall (every login accepted -> random-login control suppresses),
nobrand (accepts the defaults but the 401 does not name a camera: only the gate stops it)."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IPCAM_MODE", "patched")
REALM = "Router" if MODE == "nobrand" else "IP Camera"
DEFAULTS = {"3sadmin:27988303", "root:root"}


class Handler(BaseHTTPRequestHandler):
    server_version = "httpd"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        auth = self.headers.get("Authorization") or ""
        cred = ""
        if auth.startswith("Basic "):
            try:
                cred = base64.b64decode(auth[6:]).decode("latin-1")
            except Exception:
                cred = ""
        ok = MODE == "acceptall" and cred != "" or (MODE in ("vuln", "nobrand") and cred in DEFAULTS)
        if ok:
            return self._send(200, b"<html><body>Live view</body></html>")
        self._send(401, b"Unauthorized", [("WWW-Authenticate", 'Basic realm="%s"' % REALM)])

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
