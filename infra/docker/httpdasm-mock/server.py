#!/usr/bin/env python3
# Mock for the httpdASM directory traversal.
#
# HTTPDASM_MODE
#   vuln    : decodes %2E%2E%5C (..\\) segments and resolves them against
#             the document root, so the traversal path returns the file.
#   patched : answers 404 to every request.
#   blanket : returns the same file content for every request.
#   honeypot: fake win.ini / boot.ini for any path ENDING in the file name.
# HTTPDASM_SERVER overrides the Server header (default: none, httpdASM sends no Server header).
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("HTTPDASM_MODE", "patched")
SERVER = os.environ.get("HTTPDASM_SERVER", "")
DOCROOT = "/var/www"

WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
BOOTINI = "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
FILES = {"/windows/win.ini": WININI, "/boot.ini": BOOTINI}
BLANKET = WININI
TAILS = {"win.ini": WININI, "boot.ini": BOOTINI}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def send_response(self, code, message=None):
        # httpdASM sends no Server header unless HTTPDASM_SERVER is set
        self.log_request(code)
        self.send_response_only(code, message)
        if SERVER:
            self.send_header("Server", SERVER)

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.path.split("?", 1)[0]
        content = None
        if MODE == "vuln":
            content = FILES.get(posixpath.normpath(posixpath.join(DOCROOT, unquote(raw).replace("\\", "/").lstrip("/"))))
        elif MODE == "blanket":
            content = BLANKET
        elif MODE == "honeypot":
            for tail, fake in TAILS.items():
                if raw.endswith(tail):
                    content = fake
        if content is None:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        else:
            self._send(200, content, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
