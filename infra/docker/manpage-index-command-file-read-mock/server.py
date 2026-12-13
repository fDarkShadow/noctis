#!/usr/bin/env python3
"""PHP Manpage index.php command file read mock.

MANPAGE_MODE:
  vuln     /manpage/index.php?command=<path> returns the file content for /etc/passwd, nothing for others
  patched  command is restricted to manual pages (403 for other paths)
  echo     honeypot: every request returns a passwd-like page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MANPAGE_MODE", "patched")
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
        cmd = parse_qs(u.query).get("command", [""])[0]
        if MODE == "echo":
            return self._send(200, PASSWD)
        if u.path != "/manpage/index.php":
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, PASSWD if cmd == "/etc/passwd" else "No manual entry")
        self._send(403, "Forbidden")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
