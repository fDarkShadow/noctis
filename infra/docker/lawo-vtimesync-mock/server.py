#!/usr/bin/env python3
"""Lawo vsm LTC Time Sync web server (CVE-2024-6049), modelled on SEC Consult SA-20241024-0.

LAWO_MODE:
  vuln        "/.../" sequences leave the web root
  patched     the sequences are refused
  everywhere  answers win.ini whatever the path
  unnamed     vulnerable path handling, home page without product name
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
TRAV = "/..." * 9
MODE = os.environ.get("LAWO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "everywhere":
            return self._send(200, WININI, "text/plain")
        if self.path == "/":
            title = "Web server" if MODE == "unnamed" else "vTimeSync"
            return self._send(200, "<html><title>%s</title></html>" % title, "text/html")
        if MODE in ("vuln", "unnamed") and self.path == TRAV + "/Windows/win.ini":
            return self._send(200, WININI, "text/plain")
        self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
