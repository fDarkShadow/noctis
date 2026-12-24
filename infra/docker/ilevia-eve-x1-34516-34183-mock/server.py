#!/usr/bin/env python3
"""Ilevia EVE X1 admin panel mock (CVE-2025-34516 default login, CVE-2025-34183 log leak)."""
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

# vuln | patched | other (not an EVE server) | catchall (every URL answers the same page)
# | masked (log without any password)
MODE = os.environ.get("EVE_MODE", "patched")
SESSIONS = set()

LOGIN = ('<html><head><title>EVE Login</title></head><body><form action="login.php" method="post">'
         '<input name="userid"><input type="password" name="passwd"><input type="submit" name="login" value="login">'
         '</form><table><tr><td>General Info</td></tr><tr><td>Version</td><td>4.7.18.0.Eden</td></tr></table>'
         '</body></html>')
MAIN = '<html><head><title>EVE</title></head><body><nav>Network Services System Logout</nav></body></html>'
LOG = "2025-08-01 10:00:00 Authenticate R:1 admin s3cretpw [192.168.1.5]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=(), ct="text/html"):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "catchall":
            return self._send(200, LOG + MAIN)
        if path == "/login/login.php":
            if MODE == "other":
                return self._send(200, LOGIN.replace("EVE Login", "Router Login"))
            return self._send(200, LOGIN)
        if path == "/main/index.php":
            cookie = self.headers.get("Cookie", "")
            if any("PHPSESSID=" + sid in cookie for sid in SESSIONS):
                return self._send(200, MAIN)
            return self._send(302, headers=[("Location", "../login/login.php")])
        if path in ("/80-history/eve-server.log", "/80-history/eve.log") and MODE == "masked":
            return self._send(200, "Authenticate R:1 admin [192.168.1.5]\nAuthenticate R:1 admin **** [10.0.0.2]\n", ct="text/plain")
        if path in ("/80-history/eve-server.log", "/80-history/eve.log") and MODE in ("vuln", "other"):
            return self._send(200, LOG, ct="text/plain")
        return self._send(404, "Not Found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace"))
        if MODE == "catchall" or self.path != "/login/login.php":
            return self.do_GET()
        sid = secrets.token_hex(13)
        cookie = [("Set-Cookie", "PHPSESSID=%s; path=/" % sid)]
        if (MODE in ("vuln", "other") and form.get("userid") == ["admin"] and form.get("passwd") == ["password"]):
            SESSIONS.add(sid)
            return self._send(302, headers=cookie + [("Location", "../main/index.php")])
        return self._send(200, LOGIN, headers=cookie)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
