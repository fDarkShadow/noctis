#!/usr/bin/env python3
"""style.css of a WordPress theme (CVE-2026-40733, -40738, -40752, -40756, -40757, -62076, -62077,
-62086, -62087, -62090).

THEME: theme slug. MODE: vuln (last affected version), patched (first version outside the CVE range).
PREFIX: subdirectory WordPress is installed in. OTHER: another theme under the same path.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

# slug: (Theme Name header, last affected version, first fixed version)
THEMES = {
    "shiftup": ("ShiftUp", "1.3", "1.4"),
    "eldon": ("Eldon", "1.4.1", "1.5"),
    "manufaktursolutions": ("ManufakturSolutions", "1.1.1", "1.2"),
    "zoya": ("Zoya", "1.4", "1.5"),
    "chateau": ("Chateau", "1.2.1", "1.3"),
    "kalles": ("Kalles", "1.1.7.1", "1.1.8"),
    "avala": ("Avala", "1.1.4", "1.1.5"),
    "junotoys": ("Juno", "2.25", "2.26"),
    "equadio": ("Equadio", "1.1.4", "1.1.5"),
    "wineshop": ("WineShop", "3.20", "3.21"),
}
THEME = os.environ.get("THEME", "shiftup")
PREFIX = os.environ.get("PREFIX", "")
NAME, AFFECTED, FIXED = THEMES[THEME]
if os.environ.get("OTHER"):
    NAME = "Bookstore"
VERSION = AFFECTED if os.environ.get("MODE") == "vuln" else FIXED


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlsplit(self.path).path == f"{PREFIX}/wp-content/themes/{THEME}/style.css":
            self._send(200, f"/*\nTheme Name: {NAME}\nVersion: {VERSION}\nText Domain: {THEME}\n*/\n", "text/css")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
