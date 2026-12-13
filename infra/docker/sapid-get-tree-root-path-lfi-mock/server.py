#!/usr/bin/env python3
"""SAPID CMS get_tree.inc.php GLOBALS[root_path] LFI mock.

SAPID_MODE:
  vuln     /usr/extensions/get_tree.inc.php?GLOBALS[root_path]=/etc/passwd%00 returns the passwd file, other paths an error page
  patched  GLOBALS[root_path] is ignored (error page for anything else)
  echo     honeypot: every request returns a passwd-like page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SAPID_MODE", "patched")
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
        root_path = parse_qs(u.query).get("GLOBALS[root_path]", [""])[0]
        if MODE == "echo":
            return self._send(200, PASSWD)
        if u.path != "/usr/extensions/get_tree.inc.php":
            return self._send(404, "Not found")
        if MODE == "vuln" and root_path.startswith("/") and root_path.rstrip("\x00").endswith("etc/passwd"):
            return self._send(200, PASSWD)
        self._send(200, "<html>Access denied</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
