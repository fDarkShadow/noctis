#!/usr/bin/env python3
"""WP AutoKeyword wpakUpdateCell mock (CVE-2025-31579).
AK_MODE: vuln | patched | blocked (readme answers, admin-ajax.php refused) | other (another plugin's readme).
MOCK_BASE: directory WordPress is installed in ("" for the web root)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("AK_MODE", "patched")
BASE = os.environ.get("MOCK_BASE", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == BASE + "/wp-content/plugins/wp-autokeyword/readme.txt":
            title = "WP AutoKeyword Companion" if MODE == "other" else "WP AutoKeyword"
            self._send(200, "=== %s ===\nContributors: EXEIdeas\nStable tag: trunk\n" % title)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = parse_qs(data)
        if urlsplit(self.path).path != BASE + "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif MODE == "blocked":
            self._send(403, "Forbidden")
        else:
            table = form.get("wpak_TableName", [""])[0]
            column = form.get("wpak_ColumnName", [""])[0]
            if form.get("action") != ["wpakUpdateCell"]:
                self._send(400, "0")
                return
            m = re.fullmatch(r"(\d+)\*(\d+)=(\d+) AND a", column)
            mail = "<a href='mailto:info@exeideas.net'>info@exeideas.net</a></div>"
            if MODE == "vuln" and table == "(SELECT 1 a)x" and m and int(m[1]) * int(m[2]) == int(m[3]):
                self._send(200, "<div class='exe_error hideAfterSec'>ERROR: Duplicate Data Found. " + mail, "text/html")
            elif MODE == "vuln":
                self._send(200, "<div class='exe_error hideAfterSec'>ERROR: (Update Query) 'no such table'. " + mail, "text/html")
            else:
                self._send(200, "<div class='exe_error hideAfterSec'>ERROR: (Duplicate Query) 'syntax error'. " + mail, "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
