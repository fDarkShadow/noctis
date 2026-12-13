#!/usr/bin/env python3
"""Pivot module_db.php mock. PIVOT_MODE: vuln (pivot_path is the prefix of an include path printed in a PHP warning),
patched (parameter ignored), echo (reflects the raw query string without appending -> control suppresses).
PIVOT_DIR: directory of the app (default "/pivot")."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from mocklib import serve

MODE = os.environ.get("PIVOT_MODE", "patched")
APPDIR = os.environ.get("PIVOT_DIR", "/pivot").rstrip("/")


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
        u = urlparse(self.path)
        if u.path != APPDIR + "/modules/module_db.php":
            return self._send(404, "Not found")
        pp = parse_qs(u.query).get("pivot_path", [""])[0]
        if MODE == "vuln":
            inc = pp + "modules/module_db_xml.php"
            return self._send(200, "<b>Warning</b>: main(%s): failed to open stream in <b>module_db.php</b> on line 12" % inc)
        if MODE == "echo":
            return self._send(200, "Query: " + u.query)
        self._send(200, "<html>Pivot</html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
