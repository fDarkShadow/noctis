#!/usr/bin/env python3
"""Redeight CMS administration login (CVE-2026-53690).

REDEIGHT_MODE: vuln (userEmail reaches the SQL query, so SLEEP delays the reply), patched (prepared statement),
slow (every login takes 6 s whatever is sent), other (a login page without the userEmail field).
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("REDEIGHT_MODE", "patched")
FIELD = "login" if MODE == "other" else "userEmail"
FORM = (
    "<!DOCTYPE html><html><head><title>Panel administracyjny</title></head><body>"
    '<form method="post" action="index.php">'
    f'<input type="email" name="{FIELD}"><input type="password" name="userPassword">'
    '<input type="hidden" name="action" value="login"><button name="send">Zaloguj</button>'
    "</form></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _page(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Set-Cookie", "PHPSESSID=noctismock; path=/")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlsplit(self.path).path == "/admin/index.php":
            self._page(200, FORM)
        else:
            self._page(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"), keep_blank_values=True)
        if urlsplit(self.path).path != "/admin/index.php":
            self._page(404, "Not found")
            return
        email = form.get(FIELD, [""])[0]
        m = re.match(r"' OR \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)x\)=2-- -$", email)
        if MODE == "slow":
            time.sleep(6)
        elif MODE == "vuln" and m and "userPassword" in form and form.get("action") == ["login"]:
            time.sleep(int(m.group(1)))
        self._page(200, FORM)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
