#!/usr/bin/env python3
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

# CODO_MODE: vuln (path info printed raw), patched (path info HTML-encoded),
# noprod (reflects raw but is not Codoforum)
MODE = os.environ.get("CODO_MODE", "patched")
DIR = os.environ.get("CODO_DIR", "").rstrip("/")
SCRIPT = DIR + "/sys/Ext/hybridauth/install.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = unquote(self.path)
        if p == SCRIPT or p.startswith(SCRIPT + "/"):
            info = p[len(SCRIPT):]
            if MODE == "patched":
                info = html.escape(info, quote=True)
            name = "codoforum" if MODE != "noprod" else "otherapp"
            return self._send(200, '<html><body><h1>>HybridAuth Installer<</h1>'
                              '<form action="' + name + '/install.php' + info + '"></form></body></html>')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
