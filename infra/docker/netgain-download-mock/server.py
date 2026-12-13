#!/usr/bin/env python3
"""NetGain Enterprise Manager download_do.jsp mock.

NETGAIN_MODE: vuln (Linux host: traversal returns the passwd file) |
vuln_win (Windows host: traversal returns win.ini) |
patched (download_do.jsp refuses the request) |
blanket (honeypot: every POST returns passwd-like content)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("NETGAIN_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache-Coyote/1.1"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode(errors="replace") if n else ""
        if urlsplit(self.path).path != "/u/jsp/log/download_do.jsp":
            return self._send(404, "<html><body>Not Found</body></html>")
        fn = (parse_qs(raw, keep_blank_values=True).get("filename") or [""])[0].lower()
        if MODE == "blanket":
            return self._send(200, PASSWD, "text/plain")
        if MODE == "vuln" and fn.endswith("/etc/passwd"):
            return self._send(200, PASSWD, "text/plain")
        if MODE == "vuln_win" and fn.endswith("/windows/win.ini"):
            return self._send(200, WININI, "text/plain")
        self._send(500 if MODE != "patched" else 403, "<html><body>Error</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
