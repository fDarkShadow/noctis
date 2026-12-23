#!/usr/bin/env python3
import os
import json
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN = os.environ.get("UCP_MODE", "patched") == "vuln"
VARIANT = os.environ.get("UCP_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        if self.path != "/ucp/index.php":
            self._send(404, "Not found")
            return
        Handler.sid = secrets.token_hex(13)
        Handler.tok = secrets.token_hex(16)
        page = ('<html><form id="frm-login" method="POST" action="?display=dashboard">'
                '<input type="hidden" name="token" value="%s"><h2>User Control Panel</h2></form></html>') % Handler.tok
        self._send(200, page, headers={"Set-Cookie": "PHPSESSID=%s; path=/" % Handler.sid})

    def do_POST(self):
        form = parse_qs(self._body())
        get = lambda k: form.get(k, [""])[0]
        if self.path != "/ucp/ajax.php":
            self._send(404, "Not found")
            return
        ok = '{"status":true,"token":"%s","message":""}' % secrets.token_hex(16)
        if VARIANT == "catchall":
            self._send(200, ok, "application/json")
            return
        cookie = self.headers.get("Cookie", "")
        if get("token") != getattr(Handler, "tok", None) or getattr(Handler, "sid", "-") not in cookie:
            self._send(403, '{"error":"ajaxRequest declined"}', "application/json")
        elif (VULN and get("module") == "User" and get("command") == "login"
              and get("username") == "FreePBXUCPTemplateCreator"
              and get("password") == "979283658bbe6f7f0d67f10832584a9f"):
            self._send(200, ok, "application/json")
        else:
            self._send(200, '{"status":false,"message":"Invalid Login Credentials"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
