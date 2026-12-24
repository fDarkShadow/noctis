#!/usr/bin/env python3
"""WordPress mock for GB Forms DB (CVE-2025-5392), the Alone theme (CVE-2025-5394) and Bears Backup (CVE-2025-5396).

APP selects the component. GB Forms DB follows core/functions.php of tag 1.0.0: the nopriv AJAX action checks the
public nonce, json-decodes data and calls the named function (only array_sum is emulated)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN_MODE = os.environ.get("WP_MODE", "patched") == "vuln"
APP = os.environ.get("APP", "gbforms")
PREFIX = os.environ.get("PREFIX", "")
NO_NONCE = os.environ.get("NO_NONCE", "") == "1"
ECHO = os.environ.get("ECHO", "") == "1"
OTHER = os.environ.get("OTHER", "") == "1"
NONCE = "f785466a8e"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _path(self):
        path = self.path.split("?")[0]
        if PREFIX and not path.startswith(PREFIX + "/"):
            return None
        return path[len(PREFIX):]

    def do_GET(self):
        path = self._path()
        if path == "/" and APP == "gbforms" and not NO_NONCE and not OTHER:
            # 2.0.0 no longer prints the 1.x script data
            script = (
                'var gb-forms-db = {"ajaxurl":"/wp-admin/admin-ajax.php","sod":"%s","data":{"supported_plugins":[]}};'
                % NONCE
            ) if VULN_MODE else ""
            self._send(200, "<html><body>\n<script>\n%s\n</script>\n</body></html>\n" % script)
        elif path == "/":
            self._send(200, "<html><body>WordPress</body></html>\n")
        elif APP == "gbforms" and path == "/wp-content/plugins/gb-forms-db/readme.txt" and not ECHO:
            name = "Another Forms Plugin" if OTHER else "GB Forms DB"
            self._send(200, "=== %s ===\nStable tag: %s\n" % (name, "1.0.0" if VULN_MODE else "2.0.0"), "text/plain")
        elif APP == "alone" and path == "/wp-content/themes/alone/style.css":
            name = "Alone Again" if OTHER else "Alone"
            css = "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (name, os.environ.get("ALONE_VERSION") or ("7.8.3" if VULN_MODE else "7.8.5"))
            self._send(200, css, "text/css")
        elif APP == "bears" and path == "/wp-content/plugins/bears-backup/readme.txt":
            name = "Another Backup" if OTHER else "Bears Backup"
            self._send(200, "=== %s ===\nStable tag: %s\n" % (name, "2.0.0" if VULN_MODE else "2.1.0"), "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        if ECHO:
            # a catch-all that reflects the request must not count as execution
            self._send(200, "!@#" + form.get("data", "") + "#@!")
            return
        if self._path() != "/wp-admin/admin-ajax.php" or APP != "gbforms" or not VULN_MODE or OTHER:
            self._send(400, "0")
        elif form.get("action") != "gbfdb_talk_to_front":
            self._send(400, "0")
        elif form.get("sod") != NONCE:
            self._send(403, "-1")
        elif form.get("function") != "array_sum":
            self._send(200, "no-data")
        else:
            self._send(200, "!@#%d#@!" % sum(int(x) for x in json.loads(form.get("data", "[]"))))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
