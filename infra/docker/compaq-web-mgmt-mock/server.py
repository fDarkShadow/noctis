#!/usr/bin/env python3
"""Compaq Web-based Management mock — cpqlogin / ssllogin default administrator password.

COMPAQ_MODE
  vuln     user administrator with password "admin" answers the "CpqElm-Login: success" header
  patched  every password is refused (no success header)
  anyok    every password is accepted (the control must keep it clean)
  other    not a Compaq server: no CompaqHTTPServer banner, no cookie
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("COMPAQ_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "CompaqHTTPServer/9.9"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        if MODE == "other":
            self.send_header("Server", "nginx")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def version_string(self):
        return "nginx" if MODE == "other" else "CompaqHTTPServer/9.9"

    def do_GET(self):
        if urlsplit(self.path).path == "/cpqlogin.htm":
            extra = {} if MODE == "other" else {"Set-Cookie": "CompaqSession=abc123; path=/"}
            self._send(200, "<html>Compaq login</html>", extra)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = parse_qs(self.rfile.read(n).decode(errors="replace"))
        if self.path != "/proxy/ssllogin":
            self._send(404, "Not found")
            return
        ok = MODE == "anyok" or (MODE == "vuln" and data.get("user") == ["administrator"] and data.get("password") == ["admin"])
        self._send(200, "<html>done</html>", {"CpqElm-Login": "success"} if ok else {"CpqElm-Login": "failed"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
