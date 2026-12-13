#!/usr/bin/env python3
# Mock for CVE-2004-1646 — Xedus peer-to-peer web server directory traversal.
#
# XEDUS_MODE
#   vuln    : a request path starting with dot-dot segments is resolved against
#             the document root without clamping, so ../../../../../boot.ini
#             (with or without a leading slash) returns the file.
#   patched : rejects any path containing "..", 404.
#   blanket : returns boot.ini for every request.
#   honeypot: fake boot.ini / win.ini for any path ENDING in boot.ini / win.ini.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("XEDUS_MODE", "patched")
DOCROOT = "/xedus/www"

BOOT = (
    "[boot loader]\r\ntimeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\n"
)
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
FILES = {"/boot.ini": BOOT, "/windows/win.ini": WININI, "/winnt/win.ini": WININI}


class Handler(BaseHTTPRequestHandler):
    server_version = "Xedus/1.0"

    def log_message(self, *args):
        pass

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
        if MODE == "vuln" and ".." in raw:
            # drive-root relative: dot-dot above the root clamps at the root
            parts = [p for p in raw.split("/") if p not in ("", "..", ".")]
            content = FILES.get("/" + "/".join(parts))
        elif MODE == "blanket":
            content = BOOT
        elif MODE == "honeypot" and raw.endswith(("boot.ini", "win.ini")):
            content = BOOT if raw.endswith("boot.ini") else WININI
        if content is None:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        else:
            self._send(200, content, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
