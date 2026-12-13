#!/usr/bin/env python3
"""Siedle door controller default credentials mock (no CVE).

SIEDLE_MODE:
  vuln     Service / Siedle logs in (new session cookie), other passwords do not
  patched  every login is refused (no authenticated cookie)
  open     honeypot: /cfg/usrlist.zht shows the user list to anyone
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("SIEDLE_MODE", "patched")
ADMIN_PAGE = "<html><body><table><tr><td>usrlist.name</td></tr></table></body></html>"
LOGIN_PAGE = "<html><body><form method=post>Siedle Login</form></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Z-World Rabbit"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return "Z-World Rabbit"

    def _send(self, code, body, cookie=None):
        body = body.encode()
        self.send_response(code, None)
        self.send_header("Content-Type", "text/html")
        if cookie:
            self.send_header("Set-Cookie", cookie + "; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        cookie = self.headers.get("Cookie", "")
        if path == "/login.zht":
            self._send(200, LOGIN_PAGE, "SID=guest")
        elif path == "/cfg/usrlist.zht":
            if MODE == "open" or (MODE == "vuln" and "SID=admin" in cookie):
                self._send(200, ADMIN_PAGE)
            else:
                self._send(200, LOGIN_PAGE)
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("latin-1")
        if urlsplit(self.path).path == "/login.cgi":
            m = re.search(r"m_passwd=([^&]*)", body)
            u = re.search(r"m_user=([^&]*)", body)
            pw = unquote(m.group(1)) if m else ""
            user = unquote(u.group(1)) if u else ""
            if MODE == "vuln" and user == "Service" and pw == "Siedle":
                self._send(200, "<html><body>ok</body></html>", "SID=admin")
                return
            self._send(200, LOGIN_PAGE, "SID=guest")
            return
        self._send(404, "<html><body>Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
