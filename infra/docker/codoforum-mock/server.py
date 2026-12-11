#!/usr/bin/env python3
# Mock for CVE-2014-9261 — Codoforum 2.5.1 index.php?u=serve/attachment path traversal
# (reconstructed from the OpenVAS check: "path" is joined to the attachment folder without
# confinement, so "../../../../../sites/default/config.php" returns the raw PHP config).
#
# CODO_MODE
#   vuln     : traversal reads the configuration file; any other file → empty 200.
#   patched  : the action rejects any ".." in path (403).
#   blanket  : prints the configuration file for every request — the control must keep it clean.
#   honeypot : prints a fake configuration for any path ENDING in config.php — the control
#              (random missing folder, same ending) must keep it clean.
# CODO_DIR
#   forum folder, default "/codoforum"; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("CODO_MODE", "patched")
DIR = os.environ.get("CODO_DIR", "/codoforum")
SCRIPT = DIR + "/index.php"

CONFIG = (
    "<?php\n"
    "function get_codo_db_conf() {\n"
    "  return array(\n"
    "    'driver' => 'mysql',\n"
    "    'host' => 'localhost',\n"
    "    'database' => 'codo',\n"
    "    'username' => 'codo',\n"
    "    'password' => 'NOCTIS_MOCK_SECRET',\n"
    "  );\n"
    "}\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if q.get("u") != "serve/attachment":
            self._send(200, "<html><body>Codoforum</body></html>", "text/html")
            return
        path = q.get("path", "")
        if MODE == "blanket":
            self._send(200, CONFIG)
            return
        if MODE == "honeypot":
            self._send(200, CONFIG if path.endswith("config.php") else "")
            return
        if MODE != "vuln":
            self._send(403, "Forbidden")
            return
        if posixpath.normpath("/" + path) == "/sites/default/config.php":
            self._send(200, CONFIG)
        else:
            self._send(200, "")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
