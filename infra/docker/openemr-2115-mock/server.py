#!/usr/bin/env python3
# Mock for CVE-2012-2115 — OpenEMR 4.1.0 interface/login/validateUser.php 'u' SQL injection.
#
# The script runs  select password,length(password) as passlength from users
# where username = '$user'  and echoes "0" (32-char hash) or "1" (40-char hash),
# nothing for an unknown user. This mock evaluates just enough of the injected
# string to behave like that query: "x' OR 'a'='a" matches the (sha1) admin row,
# "x' OR 'a'='b" matches nothing, and SLEEP(n) delays the reply.
#
# OPENEMR_MODE
#   vuln    : injectable (4.1.0).
#   patched : parameter escaped — always an empty body.
#   blind   : injectable, but the page prints nothing (time-based proof only).
#   const   : answers "1" to every request on the page (must not be reported).
# OPENEMR_DIR : install path, default "/openemr"; other paths answer 404.
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("OPENEMR_MODE", "patched")
DIR = os.environ.get("OPENEMR_DIR", "/openemr")
PAGE = DIR + "/interface/login/validateUser.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != PAGE:
            return self._send(404, "Not found")
        u = parse_qs(parts.query, keep_blank_values=True).get("u", [""])[0]
        if MODE == "const":
            return self._send(200, "1")
        if MODE not in ("vuln", "blind") or "'" not in u:
            return self._send(200, "")
        m = re.search(r"sleep\((\d+)\)", u, re.I)
        if m:
            time.sleep(int(m.group(1)))
            return self._send(200, "")
        m = re.search(r"'\s*or\s*'(\w+)'\s*=\s*'(\w+)", u, re.I)
        if m and MODE == "vuln" and m.group(1) == m.group(2):
            return self._send(200, "1")
        self._send(200, "")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
