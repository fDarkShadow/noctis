#!/usr/bin/env python3
"""Joomla JA T3 Framework file parameter traversal mock.

JAT3_MODE:
  vuln     /index.php?file=<../...>etc/passwd&jat3action=gzip returns the passwd file, other paths an error page
  patched  file is validated (error page for anything else)
  echo     honeypot: every request returns a passwd-like page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("JAT3_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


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
        u = urlsplit(self.path)
        fl = parse_qs(u.query).get("file", [""])[0]
        if MODE == "echo":
            return self._send(200, PASSWD)
        if u.path != "/index.php":
            return self._send(404, "Not found")
        if MODE == "vuln" and fl.startswith("../") and fl.endswith("etc/passwd") and parse_qs(u.query).get("jat3action", [""])[0] == "gzip":
            return self._send(200, PASSWD)
        self._send(200, "<html>File not found</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
