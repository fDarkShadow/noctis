#!/usr/bin/env python3
# Mock for CVE-2017-7240 — Miele Professional PG 8528 "PST10 WebServer" path traversal
# (reconstructed from the OpenVAS check: a long run of "../" reaches /etc/shadow).
#
# PST10_MODE
#   vuln     : traversal that resolves to /etc/shadow returns root's shadow entry.
#   patched  : "..", any traversal is rejected (404).
#   blanket  : prints the shadow entry for every request except "/" — the control must keep it clean.
#   honeypot : prints it for any path ENDING in etc/shadow — the control (absent dir, same ending) must keep it clean.
# PST10_SERVER
#   Server header, default "PST10 WebServer"; another value → the banner gate keeps the feed silent.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PST10_MODE", "patched")
SERVER = os.environ.get("PST10_SERVER", "PST10 WebServer")
SHADOW = "root:$1$NOCTISMOCK$abcdefghijklmnopqrstuv:17000:0:99999:7:::\ndaemon:*:17000:0:99999:7:::\n"


class Handler(BaseHTTPRequestHandler):
    server_version = SERVER
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send(200, "<html><body>PST10</body></html>", "text/html")
        elif MODE == "blanket":
            self._send(200, SHADOW)
        elif MODE == "honeypot":
            self._send(200, SHADOW if path.endswith("etc/shadow") else "Not found")
        elif MODE == "vuln" and posixpath.normpath(path) == "/etc/shadow":
            self._send(200, SHADOW)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
