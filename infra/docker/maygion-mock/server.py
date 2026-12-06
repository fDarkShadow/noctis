#!/usr/bin/env python3
# Mock for CVE-2013-1604 — MayGion IP camera directory traversal in the default URI.
#
# The camera's embedded web server resolves "../" in the request URI against the
# file system (served as application/octet-stream). Fixed firmware 2013.04.22
# (05.53) refuses it.
#
# MAYGION_MODE
#   vuln    : traversal URIs read any file that exists.
#   patched : every traversal URI answers 404.
#   blanket : a tarpit answering EVERY request with /etc/resolv.conf — the feed's
#             absent-file control must keep it from being reported.
#   honeypot: serves resolv.conf for any URI ENDING in etc/resolv.conf, whatever
#             the directories before it — the control path ends the same way.
# MAYGION_FILES
#   both (default) : /etc/resolv.conf and /etc/passwd exist.
#   passwd         : only /etc/passwd exists (no resolv.conf).
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MAYGION_MODE", "patched")
FILES_MODE = os.environ.get("MAYGION_FILES", "both")

RESOLV = "nameserver 192.168.1.1\nnameserver 8.8.8.8\n"
PASSWD = "root:$1$abcdefgh$notarealhash:0:0:root:/root:/bin/sh\nnobody:x:99:99:nobody:/:/bin/false\n"
FILES = {"/etc/passwd": PASSWD}
if FILES_MODE == "both":
    FILES["/etc/resolv.conf"] = RESOLV
INDEX = "<html><head><title>IP Camera</title></head><body>Loading...</body></html>"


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
        path = self.path.split("?", 1)[0]
        if MODE == "blanket":
            return self._send(200, RESOLV, "application/octet-stream")
        if MODE == "honeypot" and path.endswith("etc/resolv.conf"):
            return self._send(200, RESOLV, "application/octet-stream")
        if "../" in path:
            if MODE != "vuln":
                return self._send(404, "Not found")
            # Resolve against the web root the way the camera does (clamped at /).
            target = posixpath.normpath("/www" + path)
            if target in FILES:
                return self._send(200, FILES[target], "application/octet-stream")
            return self._send(404, "Not found")
        if path in ("/", "/index.html"):
            return self._send(200, INDEX, "text/html")
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
