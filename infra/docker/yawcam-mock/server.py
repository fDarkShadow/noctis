#!/usr/bin/env python3
# Mock for CVE-2017-17662 — Yawcam 0.2.6–0.6.0 web server directory traversal
# (request shape from the CVE text: ".\./" repeated, file without extension ends with ".").
#
# YAWCAM_MODE
#   vuln     : ".\./" traversal to windows/system32/drivers/etc/hosts. returns the hosts file;
#              any other target → 404.
#   patched  : every traversal path → 404.
#   blanket  : returns the hosts file for every request — the control must keep it clean.
#   bs-vuln  : CVE-2005-1230 — "..\\" traversal; windows\\win.ini returns the file, /local.html the Yawcam
#              page; any other path → 404.
#   bs-blanket : /local.html page, win.ini text for every other request (the control must stay clean).
#   honeypot : returns the hosts file for any path ENDING in "hosts." — the control (absent
#              folder, same ending) must keep it clean.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("YAWCAM_MODE", "patched")

HOSTS = (
    "# Copyright (c) 1993-2009 Microsoft Corp.\r\n"
    "#\r\n"
    "# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\r\n"
    "127.0.0.1       localhost\r\n"
)

LOCAL_HTML = "<html><head><title>Yawcam</title></head><body>Yawcam</body></html>"
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
BS_TRAVERSAL = re.compile(r"^/(?:\.\.\\)+windows\\win\.ini$", re.I)

TRAVERSAL = re.compile(r"^/(?:\.\\\./)+windows/system32/drivers/etc/hosts\.$", re.I)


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
        path = self.path
        if MODE in ("bs-vuln", "bs-blanket"):
            if path == "/local.html":
                self._send(200, LOCAL_HTML, "text/html")
            elif MODE == "bs-blanket" or BS_TRAVERSAL.match(path):
                self._send(200, WININI)
            else:
                self._send(404, "<html><body>Not found</body></html>", "text/html")
        elif MODE == "patched" and path == "/local.html":
            self._send(200, LOCAL_HTML, "text/html")
        elif MODE == "blanket":
            self._send(200, HOSTS)
        elif MODE == "honeypot" and path.endswith("hosts."):
            self._send(200, HOSTS)
        elif MODE == "vuln" and TRAVERSAL.match(path):
            self._send(200, HOSTS)
        else:
            self._send(404, "<html><body>Not found</body></html>", "text/html")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
