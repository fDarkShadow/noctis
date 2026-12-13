#!/usr/bin/env python3
"""W-Agora fm module file parameter traversal mock.

WAGORA_MODE:
  vuln     /modules.php?mod=fm&file=<../...>etc/passwd%00 returns the passwd file, other paths an error page
  patched  file is validated (error page for anything else)
  echo     honeypot: every request returns a passwd-like page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WAGORA_MODE", "patched")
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
        fil = parse_qs(u.query).get("file", [""])[0]
        if MODE == "echo":
            return self._send(200, PASSWD)
        if u.path != "/modules.php":
            return self._send(404, "Not found")
        if MODE == "vuln" and fil.startswith("../") and fil.rstrip("\x00").endswith("etc/passwd"):
            return self._send(200, PASSWD)
        self._send(200, "<html>File not found</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
