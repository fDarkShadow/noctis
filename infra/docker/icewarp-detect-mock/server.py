#!/usr/bin/env python3
"""IceWarp Mail Server web interface detection mock (no CVE).

IWD_MODE
  vuln     Server: IceWarp on /, IceWarp markers on /webmail/ and /webmail/?interface=basic
  header   only the Server header on / (webmail pages 404)
  body1    only /webmail/ carries a marker
  body2    only /webmail/?interface=basic carries a marker
  patched  404 everywhere
  echo     every path returns a generic page (no IceWarp marker)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("IWD_MODE", "patched")
PAGE = (
    "<!DOCTYPE html>\n<html>\n<head>\n  <title>IceWarp WebClient</title>\n"
    '  <base href="http://mail.local/-.._._.--.._1234567890/webmail/">\n</head>\n'
    '<body><a href="http://www.icewarp.com">IceWarp Server</a> &copy; 2023</body></html>'
)
GENERIC = "<html><head><title>Welcome</title></head><body>hello</body></html>"


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "IceWarp/12.1.0.0" if MODE in ("vuln", "header") and self.path == "/" else "Apache"

    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlsplit(self.path)
        path, query = u.path, u.query
        if MODE == "echo":
            return self._send(200, GENERIC)
        if path == "/" and MODE in ("vuln", "header"):
            return self._send(200, GENERIC)
        if path == "/webmail/":
            if MODE == "vuln" and query == "":
                return self._send(200, PAGE)
            if MODE == "vuln" and query == "interface=basic":
                return self._send(200, PAGE)
            if MODE == "body1" and query == "":
                return self._send(200, PAGE)
            if MODE == "body2" and query == "interface=basic":
                return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
