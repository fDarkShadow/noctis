#!/usr/bin/env python3
# Mock for CVE-2001-1144 — McAfee myCIO HTTP server ".../" directory traversal.
#
# MYCIO_MODE
#   vuln    : a ".../" segment climbs out of the web root, so
#             /.../.../.../.../windows/win.ini returns the file.
#   patched : rejects any path containing "..." or ".." (404).
#   blanket : returns win.ini for every request.
#   honeypot: fake win.ini for any path ENDING in win.ini / boot.ini.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MYCIO_MODE", "patched")

WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
BOOTINI = "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINNT\r\n"
FILES = {"/windows/win.ini": WININI, "/winnt/win.ini": WININI, "/boot.ini": BOOTINI}


class Handler(BaseHTTPRequestHandler):
    server_version = "myCIO"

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
        if MODE == "vuln":
            segs = [s for s in raw.split("/") if s]
            kept = []
            for s in segs:
                if s == "...":
                    if kept:
                        kept.pop()
                else:
                    kept.append(s)
            content = FILES.get("/" + "/".join(kept).lower())
        elif MODE == "blanket":
            content = WININI
        elif MODE == "honeypot" and raw.endswith(("win.ini", "boot.ini")):
            content = WININI
        if content is None:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        else:
            self._send(200, content, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
