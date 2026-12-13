#!/usr/bin/env python3
"""Joomla! com_foto (Foto) id_categoria parameter SQL injection mock.

FOTO_MODE:
  vuln         a single quote in "id_categoria" breaks the query and PHP prints a warning
  patched      id_categoria is validated, the category is always shown
  alwayswarn   page that prints the same PHP warning on every request (control must reject it)
FOTO_DIR  Joomla folder, default "" (web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

MODE = os.environ.get("FOTO_MODE", "patched")
DIR = os.environ.get("FOTO_DIR", "")
WARN = ("<br />\n<b>Warning</b>:  Invalid argument supplied for foreach() in "
        "<b>/var/www/components/com_foto/models/foto.php</b> on line <b>73</b><br />\n")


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
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if parts.path not in (DIR + "/index.php", DIR + "/"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        page = "<html><body>%s<ul class=\"category\"><li>Home</li></ul></body></html>"
        if params.get("option") != "com_foto" or params.get("task") != "categoria":
            self._send(200, "<html><body>Welcome</body></html>")
        elif MODE == "alwayswarn":
            self._send(200, page % WARN)
        elif MODE == "vuln" and "'" in params.get("id_categoria", ""):
            self._send(200, page % WARN)
        else:
            self._send(200, page % "")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
