#!/usr/bin/env python3
"""OneOrZero Helpdesk mock — CVE-2009-0886 (default_language LFI with NUL byte).

ONEORZERO_MODE:
  vuln     login.php includes supporter/timer.js for the traversal; missing files show a PHP warning.
  patched  default_language is sanitised — the plain login page is always served.
  echo     login.php always embeds the timer.js text, with or without traversal (must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ONEORZERO_MODE", "patched")
DIRS = ("", "/oozv1657", "/helpdesk", "/oneorzero")
TIMER = "var timeSpent = 0;\nfunction tick() { timeSpent++; }\n"
LOGIN = "<html><body><h1>OneOrZero Helpdesk login</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if not any(path == d + "/common/login.php" for d in DIRS):
            return self._send(404, "Not found")
        if MODE == "vuln" and "default_language=" in query:
            val = query.split("default_language=", 1)[1].split("&")[0]
            if val.startswith("/../../supporter/timer.js"):
                return self._send(200, LOGIN + "\n" + TIMER)
            return self._send(200, "Warning: include(" + val + "): failed to open stream\n" + LOGIN)
        if MODE == "echo":
            return self._send(200, LOGIN + "\n" + TIMER)
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
