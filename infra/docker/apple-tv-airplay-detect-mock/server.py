#!/usr/bin/env python3
"""Apple TV AirPlay /server-info mock (no CVE).

GET /server-info

APPLETVAIR_MODE
  vuln     the plist with model AppleTV3,2 and osBuildVersion
  patched  404
  echo     every path returns the plist (control must suppress it)
  partial  200 plist without the model/build keys (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("APPLETVAIR_MODE", "patched")
PAGE = (
    '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict>\n'
    "<key>deviceid</key><string>58:55:CA:00:11:22</string>\n"
    "<key>macAddress</key><string>58:55:CA:00:11:22</string>\n"
    "<key>model</key>\n<string>AppleTV3,2</string>\n"
    "<key>osBuildVersion</key>\n<string>12H1006</string>\n"
    "<key>features</key><integer>1</integer>\n</dict></plist>\n"
)
PARTIAL = '<?xml version="1.0"?><plist><dict><key>features</key><string>AppleTV</string></dict></plist>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/x-apple-plist+xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/server-info":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, PARTIAL)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
