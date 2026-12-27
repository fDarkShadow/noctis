#!/usr/bin/env python3
"""WordPress Automatic mock (CVE-2024-27956): inc/csv.php runs q when integ = md5(q + password hash)."""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("WPAUTO_MODE", "patched")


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

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if MODE == "echo":
            # catch-all that sends the request back: must never be reported
            self._send(200, "DATE,ACTION,DATA,KEYWORD \n" + raw, "application/csv")
            return
        if self.path != "/wp-content/plugins/wp-automatic/inc/csv.php":
            self._send(404, "Not found")
            return
        form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        q, auth, integ = (form.get(k, "") for k in ("q", "auth", "integ"))
        if MODE != "vuln" or auth == "":
            self._send(200, "login required")
            return
        if auth.strip("\0 \t\r\n") != "":
            self._send(200, "invalid login")
            return
        if hashlib.md5(q.encode()).hexdigest() != integ:
            self._send(200, "Tampered query")
            return
        m = re.fullmatch(r"SELECT NOW\(\) AS date,(\d+)\*(\d+) AS action,CONCAT\('(\w+)','(\w+)'\) AS data", q)
        if not m:
            self._send(200, "DATE,ACTION,DATA,KEYWORD \n", "application/csv")
            return
        row = f"2024-3-13 10:00:00,{int(m[1]) * int(m[2])},{m[3]}{m[4]}, \n"
        self._send(200, "DATE,ACTION,DATA,KEYWORD \n" + row, "application/csv")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
