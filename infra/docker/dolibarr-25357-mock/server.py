#!/usr/bin/env python3
# Mock for Dolibarr CVE-2018-25357 (installer page).
# DOLIBARR_MODE: vuln (7.0.3, open installer) | patched (7.0.4) | locked (7.0.3 with
# install.lock) | configured (7.0.3 not locked: redirects to check.php).
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("DOLIBARR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _installer(self, version):
        self._send(200, '<div class="divlogoinstall"><img class="imglogoinstall" src="../theme/dolibarr_logo.png" '
                   'alt="Dolibarr logo"><br>\n%s</div><br><span class="titre">Dolibarr install or upgrade</span>' % version)

    def do_GET(self):
        if MODE == "locked" and self.path.startswith("/install/"):
            self._send(200, "Install pages have been disabled for security reason (by lock file install.lock).")
        elif self.path == "/install/index.php":
            if MODE == "configured":
                self._send(302, "", headers=[("Location", "check.php?testget=ok")])
            else:
                self._installer("7.0.4" if MODE == "patched" else "7.0.3")
        elif self.path.startswith("/install/check.php") and MODE == "configured":
            self._installer("7.0.3")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
