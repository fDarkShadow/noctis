#!/usr/bin/env python3
"""osCommerce admin shop_file_manager.php download mock.

OSC_MODE
  vuln     the download action returns /etc/passwd; absent files return an error page
  patched  the admin script demands a login (redirect-less 403)
  blanket  every request prints the passwd content (the absent-file control must catch it)
OSC_DIR    install folder, default "" (web root); other paths answer 404
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("OSC_MODE", "patched")
DIR = os.environ.get("OSC_DIR", "")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
PAGE = "/admin/shop_file_manager.php/login.php/login.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if MODE == "blanket":
            return self._send(200, PASSWD)
        u = urlsplit(self.path)
        if u.path != DIR + PAGE:
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(403, "Login required")
        q = parse_qs(u.query)
        fn = q.get("filename", [""])[0]
        if fn == "/etc/passwd":
            return self._send(200, PASSWD)
        self._send(200, "<html><body>File not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
