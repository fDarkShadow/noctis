#!/usr/bin/env python3
"""Integrate Google Drive (CVE-2024-32949) mock: admin-ajax.php and the plugin readme.

IGD_MODE  vuln     1.3.8: igd_get_users_data answers anonymous requests
          patched  1.3.9: the action is not offered to anonymous requests ("0", 400)
          version  1.3.8 readme, admin-ajax.php refused (filtering proxy)
          catchall every POST returns the user list, whatever the action
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("IGD_MODE", "patched")
VERSION = "1.3.9" if MODE == "patched" else "1.3.8"
PREFIX = os.environ.get("IGD_PREFIX", "")
README = (
    "=== Integrate Google Drive - Browse, Upload, Download, Embed Your Google Drive Files ===\n"
    f"Contributors: noctis\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Release.\n"
)
USERS = (
    '{"success":true,"data":{"roles":{"administrator":1,"editor":0},"total":1,"users":[{"id":1,'
    '"avatar":"","username":"admin","name":"admin","email":"admin@example.org","role":"Administrator","folders":[]}]}}'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.split("?", 1)[0] == PREFIX + "/wp-content/plugins/integrate-google-drive/readme.txt":
            self._send(200, README)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1"))
        if MODE == "catchall":
            self._send(200, USERS, "application/json")
        elif self.path != PREFIX + "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif (MODE == "vuln" and form.get("action") == ["igd_get_users_data"]):
            self._send(200, USERS, "application/json")
        elif MODE == "version":
            self._send(403, "Forbidden")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
