#!/usr/bin/env python3
"""FreeNAS 0.7.x WebGUI mock — /exec_raw.php (CVE-2010-20059).

vuln     exec_raw.php runs `cmd` without a login: `echo NOCTIS$((A+B))` is
         evaluated (arithmetic emulated, nothing is executed) and returned as
         text/plain, like passthru().
patched  0.7.2 rev.5543+: exec_raw.php requires a WebGUI session and
         redirects to login.php.
reflect  TN helper: a page that echoes the raw `cmd` back unevaluated.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("FREENAS_MODE", "patched")

ECHO_ARITH = re.compile(r"^echo NOCTIS\$\(\((\d+)\+(\d+)\)\)$")

LOGIN_PAGE = (
    "<html><head><title>FreeNAS</title></head><body>"
    "<form action=\"login.php\" method=\"post\">Username <input name=\"username\">"
    " Password <input type=\"password\" name=\"password\"></form></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/exec_raw.php":
            cmd = parse_qs(url.query).get("cmd", [""])[0]
            if MODE == "vuln":
                m = ECHO_ARITH.match(cmd)
                out = f"NOCTIS{int(m.group(1)) + int(m.group(2))}\n" if m else ""
                self._send(200, out, "text/plain")
            elif MODE == "reflect":
                self._send(200, cmd + "\n", "text/plain")
            else:
                self._send(302, "", extra={"Location": "/login.php"})
        elif url.path in ("/", "/login.php", "/index.php"):
            self._send(200, LOGIN_PAGE)
        else:
            self._send(404, "<h1>404 - Not Found</h1>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
