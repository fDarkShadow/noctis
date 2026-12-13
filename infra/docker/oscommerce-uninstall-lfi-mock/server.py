#!/usr/bin/env python3
# Mock for osCommerce 3.0a5 admin/includes/applications/services/pages/uninstall.php (module LFI).
#
# OSC_MODE
#   vuln    : module is used as a path; /etc/passwd is printed, absent files print nothing.
#   patched : module is validated, nothing is printed.
#   blanket : every request prints the passwd content (control must catch it).
# OSC_DIR  install folder, default "" (web root); other paths answer 404.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("OSC_MODE", "patched")
DIR = os.environ.get("OSC_DIR", "")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
PAGE = "/admin/includes/applications/services/pages/uninstall.php"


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
        if MODE == "blanket":
            return self._send(200, PASSWD)
        parts = urlsplit(self.path)
        if parts.path != DIR + PAGE:
            return self._send(404, "<html><body>Not found</body></html>")
        module = unquote(parts.query.split("module=", 1)[-1]) if "module=" in parts.query else ""
        if MODE == "vuln" and module.endswith("/etc/passwd\x00") and "noctis-absent" not in module:
            return self._send(200, "<html><body><pre>" + PASSWD + "</pre></body></html>")
        self._send(200, "<html><body>Warning: include failed</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
