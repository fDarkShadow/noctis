#!/usr/bin/env python3
"""Western Digital My Cloud mock — default admin login (empty password or "admin").

GET  /                       -> start page with a PHPSESSID cookie
POST /cgi-bin/login_mgr.cgi  -> cmd=wd_login&username=admin&pwd=<base64>&port=

WDMC_MODE
  vuln     admin with an empty password or "admin" is accepted (XML res 1 + username / WD-CSRF-TOKEN cookies)
  patched  every login is refused (res 0)
  blanket  honeypot: any password is accepted
"""
import base64
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("WDMC_MODE", "patched")
XML = '<?xml version="1.0" encoding="UTF-8"?><config><logd_eula>1</logd_eula><res>%d</res></config>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, cookies=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == "/":
            return self._send(200, "<html><body>WD My Cloud</body></html>",
                              ["PHPSESSID=%s; path=/" % secrets.token_hex(8)])
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if self.path != "/cgi-bin/login_mgr.cgi" or "PHPSESSID=" not in self.headers.get("Cookie", ""):
            return self._send(404, "Not found")
        user = form.get("username", [""])[0]
        raw = form.get("pwd", [""])[0]
        try:
            pw = base64.b64decode(raw).decode("latin-1") if raw else ""
        except Exception:
            pw = "\x00bad"
        ok = MODE == "blanket" or (MODE == "vuln" and user == "admin" and pw in ("", "admin"))
        if ok:
            return self._send(200, XML % 1, ["username=admin; path=/", "WD-CSRF-TOKEN=%s; path=/" % secrets.token_hex(8)])
        return self._send(200, XML % 0)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
