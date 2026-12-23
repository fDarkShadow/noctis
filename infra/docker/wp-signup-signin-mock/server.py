#!/usr/bin/env python3
"""WordPress + SignUp & SignIn mock for CVE-2026-12417 (replies checked on the real plugin 1.0.0).

SIGNUP_MODE:
  vuln      an empty activation code is accepted for a user with no reset pending
  patched   (default) an empty or wrong code is refused
  catchall  every password change "succeeds", even with a wrong code (false-positive guard)
  absent    plugin not installed: admin-ajax.php answers "0"
SIGNUP_DIR  optional WordPress directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SIGNUP_MODE", "patched")
DIR = os.environ.get("SIGNUP_DIR", "")
OK = '{"activation":true,"message":"Password has been changed successfully"}'
NO = '{"activation":false,"message":"Something went wrong please try again later"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        form = parse_qs(raw, keep_blank_values=True)
        if urlsplit(self.path).path != DIR + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found", "text/plain")
        if MODE == "absent" or form.get("action") != ["pravel_change_password"]:
            return self._send(400, "0")
        code = form.get("reset_activation_code", [""])[0]
        accepted = MODE == "catchall" or (MODE == "vuln" and code == "")
        self._send(200, OK if accepted else NO, "text/html; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
