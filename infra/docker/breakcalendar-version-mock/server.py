#!/usr/bin/env python3
"""BreakCalendar calendar.cgi version mock.

BREAKCAL_MODE:
  vuln     <BREAKCAL_DIR>/breakcal/calendar.cgi footer says "Powered by breakcal v1.22"
  patched  footer says "Powered by breakcal v1.5" (not affected)
  echo     every path answers 200 with a generic page without the footer
BREAKCAL_DIR: directory holding breakcal/ (default: web root)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BREAKCAL_MODE", "patched")
BASE = os.environ.get("BREAKCAL_DIR", "").rstrip("/")
PAGE = BASE + "/breakcal/calendar.cgi"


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
        path = self.path.split("?")[0]
        if MODE == "echo":
            self._send(200, "<html><body>Welcome. Powered by something else</body></html>")
        elif path == PAGE:
            ver = "1.22" if MODE == "vuln" else "1.5"
            self._send(200, "<html><body><table>calendar</table><p>Powered by breakcal v%s</p></body></html>" % ver)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
