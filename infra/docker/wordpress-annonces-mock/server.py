#!/usr/bin/env python3
"""WordPress Annonces plugin uploadPhoto.php mock. ANN_MODE: vuln (mainPluginFile prints /etc/passwd or win.ini) |
patched (parameter ignored) | echo (every request under the folder prints a passwd line -> the absent-file control
suppresses it). ANN_DIR: install folder (default /wordpress)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("ANN_MODE", "patched")
DIR = os.environ.get("ANN_DIR", "/wordpress")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"
PATH = DIR + "/wp-content/plugins/annonces/includes/lib/photo/uploadPhoto.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo" and u.path.startswith(DIR + "/"):
            return self._send(200, PASSWD)
        if u.path != PATH:
            return self._send(404, "Not found")
        f = parse_qs(u.query).get("mainPluginFile", [""])[0]
        if MODE == "vuln":
            if f == "/etc/passwd":
                return self._send(200, PASSWD)
            if f == "/windows/win.ini":
                return self._send(200, WININI)
        self._send(200, "<html></html>")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
