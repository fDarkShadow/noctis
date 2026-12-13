#!/usr/bin/env python3
"""TYPO3 mock — /typo3/fileadmin/download.php?Fichier_a_telecharger=<path> file download.

T3DL_MODE:
  vuln     Fichier_a_telecharger=../typo3conf/localconf.php returns the config, other files a not-found text
  patched  the parameter is ignored (blank 200)
  always   every request returns the config (honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("T3DL_MODE", "patched")
CONFIG = ("<?php\n$TYPO3_CONF_VARS['SYS']['sitename'] = 'x';\n$typo_db_username = 't3';\n"
          "$typo_db_password = 'secret';\n$typo_db_host = 'localhost';\n")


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
        if u.path != "/typo3/fileadmin/download.php":
            return self._send(404, "Not found")
        q = unquote(u.query)
        if MODE == "always":
            return self._send(200, CONFIG)
        if MODE == "vuln" and q.startswith("Fichier_a_telecharger="):
            name = q.split("=", 1)[1]
            if name == "../typo3conf/localconf.php":
                return self._send(200, CONFIG)
            return self._send(200, "File not found: " + name)
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
