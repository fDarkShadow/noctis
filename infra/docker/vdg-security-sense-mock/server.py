#!/usr/bin/env python3
"""Mock for VDG Security SENSE (formerly DIVA) 2.3.13 — images/ directory traversal
(CVE-2014-9452).

The embedded "Diva HTTP Plugin" server resolves ".." segments under /images/, so
GET /images/../../..<file> returns any file the service account can read. Only the
benign canned files below are served; a file that is not canned answers 404.

Modes (VDG_MODE):
  vuln      traversal works (the path is normalised like the real server does).
  patched   /images/ requests containing ".." answer 404.
  honeypot  serves a fake /etc/passwd for ANY path ending in etc/passwd, absent
            directory or not (the feed's control request must reject it).
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VDG_MODE", "patched")

FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
    "/windows/win.ini": "; for 16-bit app support\n[fonts]\n[extensions]\n",
    "/boot.ini": "[boot loader]\ntimeout=30\n",
}


class Handler(BaseHTTPRequestHandler):
    server_version = "Diva HTTP Plugin"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.path.split("?")[0]
        if MODE == "honeypot" and raw.endswith("etc/passwd"):
            return self._send(200, FILES["/etc/passwd"])
        if raw.startswith("/images/"):
            if MODE == "vuln":
                resolved = posixpath.normpath(raw)
                if resolved in FILES:
                    return self._send(200, FILES[resolved])
                if ".." in raw:
                    return self._send(404, "Not found")
                return self._send(200, "GIF89a")
            return self._send(404, "Not found")
        if raw == "/":
            return self._send(200, "<html><title>VDG Security SENSE</title></html>", "text/html")
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
