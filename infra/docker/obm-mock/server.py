#!/usr/bin/env python3
# Mock for CVE-2011-5144 — Open Business Management (OBM) test.php phpinfo().
#
# OBM_MODE
#   vuln    : obm.php is the OBM login page and test.php prints phpinfo().
#   patched : obm.php is the OBM login page, test.php is gone (404).
#   other   : not OBM — test.php prints phpinfo() but obm.php is absent (the
#             feed must stay silent: a generic phpinfo is not this product).
# OBM_BASE
#   folder holding the install, default "" (web root); e.g. /obm.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OBM_MODE", "patched")
BASE = os.environ.get("OBM_BASE", "")

LOGIN = (
    "<html><head><title>OBM 2.4.0-rc13 - Login</title></head>"
    "<body><form action=\"obm.php\" method=\"post\">Login <input name=\"login\"></form>"
    "<a href=\"http://www.obm.org\">OBM.org</a></body></html>"
)
PHPINFO = (
    "<html><head><title>phpinfo()</title></head><body>"
    "<table><tr><td>System </td><td>Linux mock 6.1</td></tr></table>"
    "<h2>Configuration</h2><h2>PHP Core</h2></body></html>"
)


class Handler(BaseHTTPRequestHandler):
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
        path = self.path.split("?", 1)[0]
        if path == BASE + "/obm.php" and MODE in ("vuln", "patched"):
            self._send(200, LOGIN)
        elif path == BASE + "/test.php" and MODE in ("vuln", "other"):
            self._send(200, PHPINFO)
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
