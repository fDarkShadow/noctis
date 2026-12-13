#!/usr/bin/env python3
"""WordPress Image Export plugin download.php traversal mock.

IMGEXP_MODE:
  vuln     /wp-content/plugins/image-export-master/download.php?file=../../etc/passwd returns the passwd file, other paths an error page
  patched  the file parameter is ignored (error page for anything else)
  echo     honeypot: every request returns a passwd-like page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("IMGEXP_MODE", "patched")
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
        fname = parse_qs(u.query).get("file", [""])[0]
        if MODE == "echo":
            return self._send(200, PASSWD)
        if u.path != "/wp-content/plugins/image-export-master/download.php":
            return self._send(404, "Not found")
        if MODE == "vuln" and fname.startswith("../") and fname.rstrip("\x00").endswith("etc/passwd"):
            return self._send(200, PASSWD)
        self._send(200, "<html>Access denied</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
