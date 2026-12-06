#!/usr/bin/env python3
# Mock for CVE-2000-0707 — PCCS MySQLDatabase Admin Tool <= 1.2.4 exposes
# pccsmysqladm/incs/dbconnect.inc (PHP source with the MySQL credentials) under
# the web root; ".inc" is not mapped to PHP, so the source is sent as-is.
#
# PCCS_MODE
#   vuln    : /pccsmysqladm/incs/dbconnect.inc is served as text/plain (source).
#   patched : the incs directory is secured (403), as the advisory recommends.
#   parsed  : .inc is executed by PHP — 200 with an empty body (nothing leaks).
#   blanket : a catch-all that returns the same PHP source for every path —
#             the feed's absent-directory control must keep it from being reported.
#   honeypot: returns the source for any path ENDING in incs/dbconnect.inc
#             (whatever comes before) — the control path ends the same way.
# Every other path answers 404 (except "/", a small index page).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PCCS_MODE", "patched")
INC_PATH = "/pccsmysqladm/incs/dbconnect.inc"

# Fake credentials only (not a real secret).
DBCONNECT_INC = (
    "<?\n"
    "/* PCCS MySQLDatabase Admin Tool - common functions and connection */\n"
    "$dbhost = \"localhost\";\n"
    "$dbuser = \"root\";\n"
    "$dbpass = \"noctis-mock-not-a-secret\";\n"
    "\n"
    "function db_connect() {\n"
    "    global $dbhost, $dbuser, $dbpass;\n"
    "    $link = mysql_connect($dbhost, $dbuser, $dbpass);\n"
    "    return $link;\n"
    "}\n"
    "?>\n"
)
INDEX = "<html><head><title>Welcome</title></head><body>It works</body></html>"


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
        path = urlsplit(self.path).path
        if MODE == "blanket":
            self._send(200, DBCONNECT_INC, "text/plain")
        elif MODE == "honeypot" and path.endswith("incs/dbconnect.inc"):
            self._send(200, DBCONNECT_INC, "text/plain")
        elif path == INC_PATH:
            if MODE == "vuln":
                self._send(200, DBCONNECT_INC, "text/plain")
            elif MODE == "parsed":
                self._send(200, "", "text/html")
            else:
                self._send(403, "<html><body><h1>Forbidden</h1></body></html>")
        elif path == "/":
            self._send(200, INDEX)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
